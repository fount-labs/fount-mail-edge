package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os/signal"
	"syscall"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/acme"
	"github.com/fount-labs/fount-mail-edge/internal/certs"
	"github.com/fount-labs/fount-mail-edge/internal/config"
	"github.com/fount-labs/fount-mail-edge/internal/deviceapi"
	"github.com/fount-labs/fount-mail-edge/internal/keys"
	"github.com/fount-labs/fount-mail-edge/internal/link"
	"github.com/fount-labs/fount-mail-edge/internal/operator"
	"github.com/fount-labs/fount-mail-edge/internal/rsatls"
	"github.com/fount-labs/fount-mail-edge/internal/smtp"
)

// runFront is mail-front in a split edge (docs/CONTAINER-SPLIT.md). It holds the
// mail-tls key and nothing from the vault. It terminates gateway mutual TLS on
// the tunnelled ports, speaks SMTP with STARTTLS, and hands each RCPT and message
// to mail-core over the link. It forwards ACME challenges and the Device API's
// TLS port to core, and makes the CSRs core orders certificates with: one for
// mail-tls, and one for the RSA key it keeps for senders that can't take ECDSA
// (internal/rsatls).
func runFront() error {
	cfg, err := config.LoadFront()
	if err != nil {
		return err
	}
	k, err := keys.LoadFront(cfg.AttestedKeyDir)
	if err != nil {
		return err
	}
	log.Printf("edge: front booting hostnames=%v core=%s", cfg.MailHostnames, cfg.CoreLink)
	log.Printf("edge: attested TLS spki(sha256)=%s", k.TLSPublicSPKI())
	rsaTLS := loadRSA(cfg.RSAKeyDir, k.TLS)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	core := &link.Client{Base: "http://" + cfg.CoreLink, HTTP: &http.Client{Timeout: 3 * time.Minute}}
	tlsEvents := smtp.NewTLSEventLog()
	certMgr := certs.NewManager()
	rsaMgr := certs.NewRSAManager()

	_, healthPort, err := net.SplitHostPort(cfg.HealthAddr)
	if err != nil {
		return err
	}
	healthSrv := &http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", healthPort), // the container's own check only
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	apiSrv := deviceAPIServer(cfg.DeviceAPIAddr, deviceAPIProxy(cfg.CoreAPI), k.DeviceAPITLSConfig())
	acmeSrv := &http.Server{
		Handler:           link.ChallengeOnly(proxyTo(cfg.CoreLink)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	smtpSrv := smtp.New(smtp.Options{
		Addr:       cfg.SMTPAddr,
		Hostname:   cfg.MailHostnames[0],
		Domain:     cfg.MailDomain,
		Certs:      certMgr,
		Store:      core,
		Recipients: core,
		MaxBytes:   cfg.MaxMessageBytes,
		RSACerts:   rsaMgr,
		PreferRSA:  config.SMTPPreferRSA(),
		MaxTLS12:   config.SMTPMaxTLS12(),
		TLSEvents:  tlsEvents,
	})
	smtpLn, err := tunnelListener(cfg.GatewayPins, k, cfg.SMTPAddr)
	if err != nil {
		return err
	}
	acmeLn, err := tunnelListener(cfg.GatewayPins, k, cfg.ACMEChallengeAddr)
	if err != nil {
		return err
	}

	errc := make(chan error, 4)
	go func() { errc <- ignoreClosed(healthSrv.ListenAndServe()) }()
	go func() { errc <- smtpSrv.Serve(ctx, smtpLn) }()
	go func() { errc <- ignoreClosed(apiSrv.ListenAndServeTLS("", "")) }()
	go func() { errc <- ignoreClosed(acmeSrv.Serve(acmeLn)) }()
	names := acme.WithBootName(cfg.MailHostnames, cfg.BootDomain)
	go frontCertLoop(ctx, core, k.TLS, certMgr, names, frontCertTiming{})
	go pushTLSEvents(ctx, core, tlsEvents, tlsEventTiming{})
	if rsaTLS != nil {
		go frontRSACertLoop(ctx, core, rsaTLS, rsaMgr, names, frontCertTiming{})
	}
	log.Printf("edge: front listening smtp=%s device-api=%s acme=%s", cfg.SMTPAddr, cfg.DeviceAPIAddr, cfg.ACMEChallengeAddr)

	select {
	case <-ctx.Done():
		log.Printf("edge: front shutdown signal")
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = apiSrv.Shutdown(sctx)
	_ = acmeSrv.Shutdown(sctx)
	_ = smtpSrv.Shutdown(sctx)
	_ = healthSrv.Shutdown(sctx)
	return err
}

// proxyTo forwards to mail-core over the closed network.
func proxyTo(hostport string) http.Handler {
	p := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: hostport})
	p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		log.Printf("edge: front: core unreachable: %v", err)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "core unreachable", http.StatusBadGateway)
	}
	return p
}

// deviceAPIProxy forwards the Device API's routes, and nothing else, to core.
// core's operator routes stay reachable only through the shim.
func deviceAPIProxy(coreAPI string) http.Handler {
	p := proxyTo(coreAPI)
	mux := http.NewServeMux()
	for _, r := range deviceapi.Routes() {
		mux.Handle(r.Pattern, p)
	}
	return mux
}

// frontCertTiming is how often front asks core for the chain. Zero values are
// the defaults; tests shorten them.
type frontCertTiming struct {
	retry, poll time.Duration
}

// frontCertLoop sends core the CSR until it takes it, then keeps fetching the
// chain, installing any whose leaf is for front's own key. Each fetch tells core
// which leaf front holds, which is what core's /ready waits for.
func frontCertLoop(ctx context.Context, core *link.Client, key *ecdsa.PrivateKey, mgr *certs.Manager, hostnames []string, t frontCertTiming) {
	chainLoop(ctx, chainRoutes{submit: core.SubmitCSR, fetch: core.Cert}, key, mgr, hostnames, t)
}

// frontRSACertLoop is frontCertLoop for the RSA key, whose CSR carries mail-tls's
// endorsement. Nothing waits on it: SMTP serves mail-tls's certificate alone
// until this one installs.
func frontRSACertLoop(ctx context.Context, core *link.Client, r *rsaKey, mgr *certs.Manager, hostnames []string, t frontCertTiming) {
	chainLoop(ctx, chainRoutes{
		label:  "RSA ",
		submit: func(ctx context.Context, csr []byte) error { return core.SubmitRSACSR(ctx, csr, r.endorsement) },
		fetch:  core.RSACert,
	}, r.key, mgr, hostnames, t)
}

// chainRoutes are the link routes for one key's CSR and chain.
type chainRoutes struct {
	label  string // in logs: "" for mail-tls
	submit func(ctx context.Context, csr []byte) error
	fetch  func(ctx context.Context, have string) ([]byte, bool, error)
}

func chainLoop(ctx context.Context, routes chainRoutes, key crypto.Signer, mgr *certs.Manager, hostnames []string, t frontCertTiming) {
	if t.retry == 0 {
		t.retry = 5 * time.Second
	}
	if t.poll == 0 {
		t.poll = 30 * time.Second
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: hostnames}, key)
	if err != nil {
		log.Printf("edge: front: %sCSR: %v", routes.label, err)
		return
	}
	for {
		err := routes.submit(ctx, csr)
		if err == nil {
			log.Printf("edge: front: core took the %sCSR", routes.label)
			break
		}
		log.Printf("edge: front: %sCSR not taken yet: %v", routes.label, err)
		if !wait(ctx, t.retry) {
			return
		}
	}
	for {
		have := ""
		if c, _ := mgr.Current(); c != nil && len(c.Certificate) > 0 {
			have = link.LeafHash(c.Certificate[0])
		}
		changed, err := installChain(ctx, routes, key, mgr, have)
		if err != nil {
			log.Printf("edge: front: %schain: %v", routes.label, err)
		}
		next := t.poll
		switch {
		case changed:
			next = 0 // tell core at once, so /ready passes
		case have == "":
			next = t.retry
		}
		if !wait(ctx, next) {
			return
		}
	}
}

func fetchChain(ctx context.Context, core *link.Client, key *ecdsa.PrivateKey, mgr *certs.Manager, have string) (bool, error) {
	return installChain(ctx, chainRoutes{fetch: core.Cert}, key, mgr, have)
}

func installChain(ctx context.Context, routes chainRoutes, key crypto.Signer, mgr *certs.Manager, have string) (bool, error) {
	pemBytes, ok, err := routes.fetch(ctx, have)
	if err != nil || !ok {
		return false, err
	}
	cert, err := certs.ParseChain(pemBytes)
	if err != nil {
		return false, err
	}
	if have != "" && link.LeafHash(cert.Certificate[0]) == have {
		return false, nil
	}
	if !certs.SameKey(cert.Leaf.PublicKey, key.Public()) {
		return false, errors.New("core's chain isn't for this front's key")
	}
	if time.Now().After(cert.Leaf.NotAfter) {
		return false, fmt.Errorf("core's chain expired %s", cert.Leaf.NotAfter)
	}
	cert.PrivateKey = key
	mgr.Set(cert)
	log.Printf("edge: front: %scertificate installed, leaf %s", routes.label, link.LeafHash(cert.Certificate[0]))
	return true, nil
}

// tlsEventTiming paces pushTLSEvents; zero fields take the defaults.
type tlsEventTiming struct {
	settle  time.Duration // how long to gather events before a push
	retry   time.Duration // after a failed push
	refresh time.Duration // a push with nothing new, so a restarted core relearns them
}

// pushTLSEvents keeps core's copy of front's TLS events current, for
// /operator/status, which core serves. Core never dials front, so front pushes
// after each new event and now and then besides.
func pushTLSEvents(ctx context.Context, core *link.Client, events *smtp.TLSEventLog, t tlsEventTiming) {
	if t.settle == 0 {
		t.settle = time.Second
	}
	if t.retry == 0 {
		t.retry = 10 * time.Second
	}
	if t.refresh == 0 {
		t.refresh = 5 * time.Minute
	}
	next := t.refresh
	for {
		select {
		case <-ctx.Done():
			return
		case <-events.Changed():
			if !wait(ctx, t.settle) {
				return
			}
		case <-time.After(next):
		}
		next = t.refresh
		got := events.Events()
		if len(got) == 0 {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := core.PushTLSEvents(pctx, got)
		cancel()
		if err != nil {
			log.Printf("edge: front: TLS events not pushed: %v", err)
			next = t.retry
		}
	}
}

// rsaKey is the edge's RSA STARTTLS key and mail-tls's endorsement of it.
type rsaKey struct {
	key         *rsa.PrivateKey
	spki        string
	endorsement []byte
}

// loadRSA reads this boot's RSA key from dir, or makes it, and has mail-tls
// endorse it. On any failure it returns nil, and the edge serves mail-tls's
// certificate alone, as it did before there was an RSA key.
func loadRSA(dir string, tlsKey *ecdsa.PrivateKey) *rsaKey {
	key, created, err := rsatls.LoadOrCreate(dir)
	if err != nil {
		log.Printf("edge: rsa TLS off, serving ECDSA alone: %v", err)
		return nil
	}
	spki, sig, err := rsatls.Endorse(tlsKey, &key.PublicKey)
	if err != nil {
		log.Printf("edge: rsa TLS off, serving ECDSA alone: endorsing: %v", err)
		return nil
	}
	how := "kept from earlier this boot"
	if created {
		how = "new this boot"
	}
	log.Printf("edge: rsa TLS spki(sha256)=%s endorsement=%s (%s)", spki, base64.StdEncoding.EncodeToString(sig), how)
	return &rsaKey{key: key, spki: spki, endorsement: sig}
}

// status is the key as /operator/status publishes it.
func (r *rsaKey) status() *operator.RSATLS {
	return &operator.RSATLS{SPKISHA256: r.spki, Statement: string(rsatls.Statement(r.spki)), Endorsement: r.endorsement}
}

func wait(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
