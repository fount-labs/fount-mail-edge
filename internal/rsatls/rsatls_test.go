package rsatls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"testing"
)

func TestRestartReusesTheKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fount")
	first, created, err := LoadOrCreate(dir)
	if err != nil || !created {
		t.Fatalf("first start: created %v, %v", created, err)
	}
	if first.N.BitLen() != Bits {
		t.Fatalf("key is %d bits", first.N.BitLen())
	}
	fi, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, want 0600", fi.Mode().Perm())
	}
	again, created, err := LoadOrCreate(dir)
	if err != nil || created {
		t.Fatalf("restart: created %v, %v", created, err)
	}
	a, _ := SPKIHash(&first.PublicKey)
	b, _ := SPKIHash(&again.PublicKey)
	if a != b {
		t.Fatalf("restart made a new key: %s, then %s", a, b)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("key dir holds %d entries, want only the key", len(entries))
	}
}

func TestLoadRefusesAnotherKind(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("loaded a key file that isn't an RSA key")
	}
}

func TestEndorsementVerifies(t *testing.T) {
	tlsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048) // the statement doesn't depend on the size
	if err != nil {
		t.Fatal(err)
	}
	spki, sig, err := Endorse(tlsKey, &rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(&tlsKey.PublicKey, spki, sig); err != nil {
		t.Fatalf("mail-tls's own endorsement: %v", err)
	}
	if err := Verify(&other.PublicKey, spki, sig); err == nil {
		t.Fatal("verified with a different mail-tls key")
	}
	otherRSA, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherSPKI, _ := SPKIHash(&otherRSA.PublicKey)
	if err := Verify(&tlsKey.PublicKey, otherSPKI, sig); err == nil {
		t.Fatal("verified for a different RSA key")
	}
	if err := Verify(&tlsKey.PublicKey, "zz", sig); err == nil {
		t.Fatal("verified a malformed SPKI hash")
	}
	if string(Statement(spki)) != "fount-mail-edge rsa-tls v1\n"+spki {
		t.Fatalf("statement = %q", Statement(spki))
	}
}
