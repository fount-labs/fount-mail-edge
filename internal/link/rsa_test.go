package link

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/rsatls"
)

var (
	rsaOnce sync.Once
	rsaKeys [2]*rsa.PrivateKey
)

// testRSAKeys are two RSA keys of rsatls.Bits, made once: they're slow to make.
func testRSAKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	rsaOnce.Do(func() {
		for i := range rsaKeys {
			k, err := rsa.GenerateKey(rand.Reader, rsatls.Bits)
			if err != nil {
				panic(err)
			}
			rsaKeys[i] = k
		}
	})
	return rsaKeys[0], rsaKeys[1]
}

func endorse(t *testing.T, tlsKey *ecdsa.PrivateKey, k *rsa.PrivateKey) []byte {
	t.Helper()
	_, sig, err := rsatls.Endorse(tlsKey, &k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestCheckRSACSR(t *testing.T) {
	tlsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherTLS, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := testRSAKeys(t)
	small, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := csrFor(t, key, &x509.CertificateRequest{DNSNames: []string{"mx2.example", "mx1.example"}})
	sig := endorse(t, tlsKey, key)
	got, err := CheckRSACSR(good, sig, &tlsKey.PublicKey, hosts)
	if err != nil {
		t.Fatalf("good RSA CSR: %v", err)
	}
	if !got.Key.Equal(&key.PublicKey) {
		t.Fatal("wrong key")
	}
	if want, _ := rsatls.SPKIHash(&key.PublicKey); got.SPKIHash != want {
		t.Fatalf("SPKI hash %s, want %s", got.SPKIHash, want)
	}
	for name, c := range map[string]struct {
		der, sig []byte
		tls      *ecdsa.PublicKey
	}{
		"another mail-tls":  {good, sig, &otherTLS.PublicKey},
		"no endorsement":    {good, nil, &tlsKey.PublicKey},
		"endorses another":  {good, endorse(t, otherTLS, key), &tlsKey.PublicKey},
		"2048 bits":         {csrFor(t, small, &x509.CertificateRequest{DNSNames: hosts}), endorse(t, tlsKey, small), &tlsKey.PublicKey},
		"ecdsa key":         {csrFor(t, tlsKey, &x509.CertificateRequest{DNSNames: hosts}), sig, &tlsKey.PublicKey},
		"other names":       {csrFor(t, key, &x509.CertificateRequest{DNSNames: []string{"mx1.example"}}), sig, &tlsKey.PublicKey},
		"extra email":       {csrFor(t, key, &x509.CertificateRequest{DNSNames: hosts, EmailAddresses: []string{"a@b"}}), sig, &tlsKey.PublicKey},
		"garbage":           {[]byte("not a csr"), sig, &tlsKey.PublicKey},
		"bad CSR signature": {append(append([]byte(nil), good[:len(good)-4]...), 0, 0, 0, 0), sig, &tlsKey.PublicKey},
	} {
		if _, err := CheckRSACSR(c.der, c.sig, c.tls, hosts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRSACSROverTheLink(t *testing.T) {
	s, c := newPair(t, 1<<10)
	ctx := context.Background()
	tlsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, other := testRSAKeys(t)
	rsaCSR := csrFor(t, key, &x509.CertificateRequest{DNSNames: hosts})

	if err := c.SubmitRSACSR(ctx, rsaCSR, endorse(t, tlsKey, key)); err == nil || !strings.Contains(err.Error(), "425") {
		t.Fatalf("RSA CSR before the mail-tls CSR: %v", err)
	}
	if _, _, ok := s.RSAEndorsement(); ok {
		t.Fatal("an endorsement before any RSA CSR")
	}
	if err := c.SubmitCSR(ctx, csrFor(t, tlsKey, &x509.CertificateRequest{DNSNames: hosts})); err != nil {
		t.Fatal(err)
	}
	if err := c.SubmitRSACSR(ctx, rsaCSR, endorse(t, tlsKey, other)); err == nil {
		t.Fatal("core took an RSA CSR whose endorsement names another key")
	}
	sig := endorse(t, tlsKey, key)
	if err := c.SubmitRSACSR(ctx, rsaCSR, sig); err != nil {
		t.Fatal(err)
	}
	// A restarted front reloads its RSA key and sends it again.
	if err := c.SubmitRSACSR(ctx, csrFor(t, key, &x509.CertificateRequest{DNSNames: hosts}), endorse(t, tlsKey, key)); err != nil {
		t.Fatalf("same key again: %v", err)
	}
	if err := c.SubmitRSACSR(ctx, csrFor(t, other, &x509.CertificateRequest{DNSNames: hosts}), endorse(t, tlsKey, other)); err == nil {
		t.Fatal("core took a second RSA key in one boot")
	}
	got, err := s.RSACSR(ctx)
	if err != nil || !got.Key.Equal(&key.PublicKey) || !bytes.Equal(got.Endorsement, sig) {
		t.Fatalf("core's RSA CSR: %v", err)
	}
	spki, gotSig, ok := s.RSAEndorsement()
	if !ok || spki != got.SPKIHash || rsatls.Verify(&tlsKey.PublicKey, spki, gotSig) != nil {
		t.Fatal("published endorsement doesn't verify")
	}

	// The RSA chain is served on its own route, and doesn't move readiness.
	if _, ok, err := c.RSACert(ctx, ""); ok || err != nil {
		t.Fatalf("no RSA chain yet: ok %v, %v", ok, err)
	}
	chain := []byte("-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n")
	s.SetRSACert(func() []byte { return chain })
	if b, ok, err := c.RSACert(ctx, LeafHash([]byte("rsa leaf"))); err != nil || !ok || !bytes.Equal(b, chain) {
		t.Fatalf("RSACert = %q, %v, %v", b, ok, err)
	}
	if s.FrontHas([]byte("rsa leaf")) {
		t.Fatal("the RSA chain counted toward front's mail-tls leaf")
	}
	if _, ok, _ := c.Cert(ctx, ""); ok {
		t.Fatal("the mail-tls route served the RSA chain")
	}
}

func TestRSACSRVersionIsChecked(t *testing.T) {
	_, c := newPair(t, 1<<10)
	resp, err := c.do(context.Background(), http.MethodPost, "/link/rsa/csr", strings.NewReader(`{"v":2,"csr":"","endorsement":""}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("v2 answered %d", resp.StatusCode)
	}
}
