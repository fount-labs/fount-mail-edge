package generation

import (
	"crypto/ed25519"
	"testing"
)

// FuzzVerify feeds arbitrary tokens to Verify, which now also runs on every
// routing load. Only the authority signed anything here, so whatever verifies
// must say what it signed.
func FuzzVerify(f *testing.F) {
	apub, apriv, _ := ed25519.GenerateKey(nil)
	cpub, _, _ := ed25519.GenerateKey(nil)
	tok, err := Sign(apriv, Cert{Generation: 3, Key: cpub, IssuedAt: 1})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(tok)
	f.Add("")
	f.Add(".")
	f.Add("e30.")
	f.Fuzz(func(t *testing.T, token string) {
		c, err := Verify(token, apub)
		if err != nil {
			return
		}
		if c.Generation != 3 || !cpub.Equal(ed25519.PublicKey(c.Key)) {
			t.Fatalf("accepted %q as %+v", token, c)
		}
	})
}
