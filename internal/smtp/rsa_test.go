package smtp

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// notReady is a CertSource with nothing servable yet, as the RSA certificate is
// until its first order lands.
type notReady struct{}

func (notReady) Current() (*tls.Certificate, bool) { return nil, false }

func leafFor(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: testHostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{testHostname},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func dualCerts(t *testing.T) (ec, rs tls.Certificate) {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return leafFor(t, ecKey), leafFor(t, rsaKey)
}

// microsoftTLS12 is what Exchange Online offers: TLS 1.2, ECDHE_RSA suites only
// (its documented list, as far as Go's client implements it).
func microsoftTLS12() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         testHostname,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		},
	}
}

// handshake runs EHLO and STARTTLS and returns the leaf the server presented, or
// the handshake's error.
func handshake(t *testing.T, addr string, cfg *tls.Config) (*x509.Certificate, error) {
	t.Helper()
	c := dial(t, addr)
	c.send("EHLO client.example")
	c.expect("250")
	c.send("STARTTLS")
	c.expect("220")
	tc := tls.Client(c.conn, cfg)
	if err := tc.Handshake(); err != nil {
		return nil, err
	}
	c.conn, c.r = tc, bufio.NewReader(tc)
	c.send("EHLO client.example")
	c.expect("250")
	return tc.ConnectionState().PeerCertificates[0], nil
}

func dualServer(t *testing.T, ec tls.Certificate, rsaCerts CertSource) string {
	t.Helper()
	return serve(t, Options{
		Hostname: testHostname,
		Domain:   testDomain,
		Certs:    staticCert{ec},
		RSACerts: rsaCerts,
		Store:    &captureStore{},
		MaxBytes: 4096,
	})
}

func TestMicrosoftSuitesGetTheRSACertificate(t *testing.T) {
	ec, rs := dualCerts(t)
	addr := dualServer(t, ec, staticCert{rs})

	leaf, err := handshake(t, addr, microsoftTLS12())
	if err != nil {
		t.Fatalf("a Microsoft-shaped TLS 1.2 client can't STARTTLS: %v", err)
	}
	if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatalf("served a %T leaf to an RSA-only client", leaf.PublicKey)
	}

	leaf, err = handshake(t, addr, &tls.Config{InsecureSkipVerify: true, ServerName: testHostname})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("served a %T leaf to a client that takes ECDSA", leaf.PublicKey)
	}
	// A TLS 1.2 client that offers both kinds of suite still gets mail-tls's.
	leaf, err = handshake(t, addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("served a %T leaf to a TLS 1.2 client that takes ECDSA", leaf.PublicKey)
	}
	// SNI for a name the certificates don't hold doesn't change the choice.
	cfg := microsoftTLS12()
	cfg.ServerName = "elsewhere.example"
	if leaf, err := handshake(t, addr, cfg); err != nil {
		t.Fatal(err)
	} else if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatalf("served a %T leaf to an RSA-only client with another SNI", leaf.PublicKey)
	}
}

// Without an RSA certificate, nil or not yet ready, the edge serves mail-tls's
// alone, as it always has: ECDSA clients work and RSA-only ones can't.
func TestWithoutRSACertificateOnlyECDSAServes(t *testing.T) {
	ec, _ := dualCerts(t)
	for name, src := range map[string]CertSource{"nil": nil, "not ready": notReady{}} {
		addr := dualServer(t, ec, src)
		leaf, err := handshake(t, addr, &tls.Config{InsecureSkipVerify: true, ServerName: testHostname})
		if err != nil {
			t.Fatalf("%s: default client: %v", name, err)
		}
		if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
			t.Fatalf("%s: served a %T leaf", name, leaf.PublicKey)
		}
		if _, err := handshake(t, addr, microsoftTLS12()); err == nil {
			t.Fatalf("%s: an RSA-only client completed a handshake with no RSA certificate", name)
		}
	}
}

// A TLS 1.3 client that accepts only RSA-PSS signatures gets the RSA
// certificate. Go's client always offers ECDSA too, so this drives the choice
// with the ClientHello such a client sends, then completes a handshake with the
// chosen certificate.
func TestTLS13RSAPSSOnlyGetsTheRSACertificate(t *testing.T) {
	ec, rs := dualCerts(t)
	pick := pickCertificate([]tls.Certificate{ec, rs})
	hello := &tls.ClientHelloInfo{
		CipherSuites:      []uint16{tls.TLS_AES_256_GCM_SHA384, tls.TLS_AES_128_GCM_SHA256},
		ServerName:        testHostname,
		SupportedCurves:   []tls.CurveID{tls.X25519, tls.CurveP256},
		SupportedPoints:   []uint8{0},
		SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512},
		SupportedVersions: []uint16{tls.VersionTLS13},
	}
	got, err := pick(hello)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.PrivateKey.(*rsa.PrivateKey); !ok {
		t.Fatalf("picked a %T certificate for an RSA-PSS-only client", got.PrivateKey)
	}
	hello.SignatureSchemes = append(hello.SignatureSchemes, tls.ECDSAWithP256AndSHA256)
	if got, _ := pick(hello); got.PrivateKey != ec.PrivateKey {
		t.Fatal("didn't prefer mail-tls's certificate for a client that takes ECDSA")
	}

	// And a TLS 1.3 handshake completes on the RSA certificate with the server's
	// own config, the ClientHello narrowed to RSA-PSS before it picks.
	srv := New(Options{Certs: staticCert{ec}, RSACerts: staticCert{rs}})
	sc := srv.tlsConfig(&ec, nil)
	inner := sc.GetCertificate
	sc.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		h.SignatureSchemes = []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512}
		return inner(h)
	}
	cc, sconn := net.Pipe()
	defer cc.Close()
	defer sconn.Close()
	go func() { _ = tls.Server(sconn, sc).Handshake() }()
	tc := tls.Client(cc, &tls.Config{InsecureSkipVerify: true, ServerName: testHostname, MinVersion: tls.VersionTLS13})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS 1.3 on the RSA certificate: %v", err)
	}
	if _, ok := tc.ConnectionState().PeerCertificates[0].PublicKey.(*rsa.PublicKey); !ok {
		t.Fatal("the TLS 1.3 handshake didn't use the RSA certificate")
	}
}

// PreferRSA serves the RSA certificate to anyone who can use it, ECDSA to anyone
// who can't, and changes nothing while the RSA certificate isn't ready.
func TestPreferRSAServesRSAFirst(t *testing.T) {
	ec, rs := dualCerts(t)
	opts := func(rsaCerts CertSource) Options {
		return Options{Hostname: testHostname, Domain: testDomain, Certs: staticCert{ec}, RSACerts: rsaCerts, PreferRSA: true, Store: &captureStore{}, MaxBytes: 4096}
	}
	addr := serve(t, opts(staticCert{rs}))
	for name, cfg := range map[string]*tls.Config{
		"default TLS 1.3": {InsecureSkipVerify: true, ServerName: testHostname},
		"TLS 1.2 both":    {InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12},
		"Microsoft":       microsoftTLS12(),
	} {
		leaf, err := handshake(t, addr, cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
			t.Fatalf("%s: served a %T leaf with PreferRSA", name, leaf.PublicKey)
		}
	}
	ecdsaOnly := &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	if leaf, err := handshake(t, addr, ecdsaOnly); err != nil {
		t.Fatal(err)
	} else if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("served a %T leaf to an ECDSA-only client", leaf.PublicKey)
	}

	addr = serve(t, opts(notReady{}))
	if leaf, err := handshake(t, addr, &tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatal(err)
	} else if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("served a %T leaf with no RSA certificate ready", leaf.PublicKey)
	}
}

// MaxTLS12 holds a TLS 1.3 client to TLS 1.2; without it the same client gets 1.3.
func TestMaxTLS12CapsTheVersion(t *testing.T) {
	ec, rs := dualCerts(t)
	for _, capped := range []bool{false, true} {
		addr := serve(t, Options{Hostname: testHostname, Domain: testDomain, Certs: staticCert{ec}, RSACerts: staticCert{rs}, MaxTLS12: capped, Store: &captureStore{}, MaxBytes: 4096})
		c := dial(t, addr)
		c.send("EHLO client.example")
		c.expect("250")
		c.send("STARTTLS")
		c.expect("220")
		tc := tls.Client(c.conn, &tls.Config{InsecureSkipVerify: true, ServerName: testHostname})
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		want := uint16(tls.VersionTLS13)
		if capped {
			want = tls.VersionTLS12
		}
		if got := tc.ConnectionState().Version; got != want {
			t.Fatalf("MaxTLS12=%v negotiated %x, want %x", capped, got, want)
		}
	}
}

// STARTTLS never sends a session ticket: Exchange Online hangs up on Go's
// early TLS 1.3 NewSessionTicket (golang/go#70232).
func TestSTARTTLSSendsNoSessionTicket(t *testing.T) {
	ec, rs := dualCerts(t)
	addr := dualServer(t, ec, staticCert{rs})
	cache := tls.NewLRUClientSessionCache(4)
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: testHostname, ClientSessionCache: cache}
	if _, err := handshake(t, addr, cfg); err != nil {
		t.Fatal(err)
	}
	if s, ok := cache.Get(testHostname); ok && s != nil {
		t.Fatal("the server issued a session ticket")
	}
}
