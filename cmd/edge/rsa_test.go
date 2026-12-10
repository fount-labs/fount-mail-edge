package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/certs"
	"github.com/fount-labs/fount-mail-edge/internal/config"
	"github.com/fount-labs/fount-mail-edge/internal/link"
	"github.com/fount-labs/fount-mail-edge/internal/rsatls"
)

// A restarted front reloads the RSA key it made earlier in the boot, with the
// same SPKI, and core takes its CSR again.
func TestFrontRestartReusesTheRSAKey(t *testing.T) {
	k := testKeys(t)
	dir := filepath.Join(t.TempDir(), "run-fount")
	first := loadRSA(dir, k.TLS)
	if first == nil {
		t.Fatal("no RSA key")
	}
	again := loadRSA(dir, k.TLS)
	if again == nil || again.spki != first.spki || !again.key.Equal(first.key) {
		t.Fatal("a restart within the boot made a new RSA key")
	}
	if err := rsatls.Verify(&k.TLS.PublicKey, again.spki, again.endorsement); err != nil {
		t.Fatal(err)
	}
	st := again.status()
	if st.SPKISHA256 != first.spki || st.Statement != "fount-mail-edge rsa-tls v1\n"+first.spki {
		t.Fatalf("status = %+v", st)
	}

	hosts := []string{"mx1.example"}
	ls := link.NewServer(hosts, "", 1<<20, nil)
	srv := httptest.NewServer(ls)
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timing := frontCertTiming{retry: 10 * time.Millisecond, poll: 10 * time.Millisecond}
	client := &link.Client{Base: srv.URL}
	go frontCertLoop(ctx, client, k.TLS, certs.NewManager(), hosts, timing)
	front1, stop1 := context.WithCancel(ctx)
	go frontRSACertLoop(front1, client, first, certs.NewRSAManager(), hosts, timing)
	req, err := ls.RSACSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stop1()
	// The restarted front's CSR is for the same key, so core still has one RSA key.
	if err := client.SubmitRSACSR(ctx, csrBytes(t, again.key, hosts), again.endorsement); err != nil {
		t.Fatalf("core refused the restarted front's RSA CSR: %v", err)
	}
	if !req.Key.Equal(&again.key.PublicKey) {
		t.Fatal("core holds another RSA key")
	}
}

// Core orders mail-tls's chain and the RSA chain from front's two CSRs; front
// installs each with its own key; /ready passes on mail-tls's chain alone; and a
// chain for the wrong key never installs.
func TestFrontAndCoreShareTheRSACertificate(t *testing.T) {
	hosts := []string{"mx1.example", "mx2.example"}
	ls := link.NewServer(hosts, "", 1<<20, nil)
	coreMgr, coreRSA := certs.NewManager(), certs.NewRSAManager()
	ls.SetCert(func() []byte {
		if c, ok := coreMgr.Current(); ok {
			return certs.ChainPEM(c)
		}
		return nil
	})
	ls.SetRSACert(func() []byte {
		if c, ok := coreRSA.Current(); ok {
			return certs.ChainPEM(c)
		}
		return nil
	})
	srv := httptest.NewServer(ls)
	defer srv.Close()
	ready := frontReady{coreMgr, ls}

	k := testKeys(t)
	r := loadRSA(t.TempDir(), k.TLS)
	frontMgr, frontRSA := certs.NewManager(), certs.NewRSAManager()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timing := frontCertTiming{retry: 10 * time.Millisecond, poll: 10 * time.Millisecond}
	client := &link.Client{Base: srv.URL}
	go frontCertLoop(ctx, client, k.TLS, frontMgr, hosts, timing)
	go frontRSACertLoop(ctx, client, r, frontRSA, hosts, timing)

	_, _, pub, err := ls.CSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, err := ls.RSACSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t)

	// A chain for mail-tls's key on the RSA route is refused.
	wrong, _ := certs.ParseChain(ca.chainFor(t, pub, hosts))
	coreRSA.Set(wrong)
	time.Sleep(50 * time.Millisecond)
	if _, ok := frontRSA.Current(); ok {
		t.Fatal("front installed mail-tls's chain as its RSA certificate")
	}

	// mail-tls's chain alone makes core ready.
	ecChain, _ := certs.ParseChain(ca.chainFor(t, pub, hosts))
	coreMgr.Set(ecChain)
	waitFor(t, "core's /ready on mail-tls's chain alone", func() bool { _, ok := ready.Current(); return ok })

	rsaChain, _ := certs.ParseChain(ca.chainFor(t, req.Key, hosts))
	coreRSA.Set(rsaChain)
	waitFor(t, "front's RSA certificate", func() bool { _, ok := frontRSA.Current(); return ok })
	got, _ := frontRSA.Current()
	if got.PrivateKey != r.key {
		t.Fatal("front's RSA certificate isn't paired with its RSA key")
	}
	if _, ok := got.Leaf.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatal("front's RSA certificate has another kind of key")
	}
	if _, err := tls.X509KeyPair(certs.ChainPEM(got), rsaKeyPEM(t, r.key)); err != nil {
		t.Fatalf("front's RSA certificate and key don't pair: %v", err)
	}
	if ec, _ := frontMgr.Current(); ec == nil || ec.PrivateKey != k.TLS {
		t.Fatal("front's mail-tls certificate changed")
	}
}

// Where the RSA key can't be kept, as when the volume is missing, there's no RSA
// key, and front serves mail-tls's certificate alone.
func TestRSAKeyFailureLeavesRSAOff(t *testing.T) {
	k := testKeys(t)
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := loadRSA(filepath.Join(file, "sub"), k.TLS); r != nil {
		t.Fatal("made an RSA key where it can't be kept")
	}
}

// Core's RSA order waits for mail-tls's chain, so that one goes first.
func TestRSAOrderWaitsForMailTLS(t *testing.T) {
	old := servablePoll
	servablePoll = 5 * time.Millisecond
	t.Cleanup(func() { servablePoll = old })
	mgr := certs.NewManager()
	done := make(chan bool, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { done <- waitServable(ctx, mgr) }()
	select {
	case <-done:
		t.Fatal("went ahead with no mail-tls certificate")
	case <-time.After(30 * time.Millisecond):
	}
	k := testKeys(t)
	chain, _ := certs.ParseChain(newTestCA(t).chainFor(t, &k.TLS.PublicKey, []string{"mx1.example"}))
	mgr.Set(chain)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("waitServable gave up")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never saw the mail-tls certificate")
	}
}

func csrBytes(t *testing.T, key *rsa.PrivateKey, hosts []string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: hosts}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func rsaKeyPEM(t *testing.T, k *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("never saw %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Only mail-front mounts the RSA key's volume, at the path the edge reads by
// default, and it's an in-memory volume, not a persistent one.
func TestSplitConfigGivesOnlyFrontTheRSAVolume(t *testing.T) {
	text := readFile(t, splitConfig)
	mount := "\n    volumes:\n      - mail-front-rsa:" + config.RSAKeyDir()
	for _, name := range splitContainers {
		block := containerBlock(t, text, name)
		has := strings.Contains(block, mount)
		if has != (name == "mail-front") {
			t.Errorf("%s mounts the RSA volume: %v", name, has)
		}
		if name != "mail-front" && strings.Contains(block, "mail-front-rsa") {
			t.Errorf("%s names the RSA volume", name)
		}
		if strings.Contains(block, "persistent_volumes") {
			t.Errorf("%s has a persistent volume", name)
		}
	}
}
