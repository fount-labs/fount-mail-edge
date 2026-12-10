// Package rsatls holds mail-front's RSA STARTTLS key and the endorsement that
// ties it to the attested mail-tls key.
//
// Why: Microsoft 365 and Outlook.com send over TLS 1.2 with ECDHE_RSA suites
// only, so they can't complete a handshake with the ECDSA mail-tls certificate,
// and Exchange Online then falls back to plaintext, which the edge refuses. The
// edge serves an RSA certificate alongside the ECDSA one, and Go picks per
// ClientHello. Tinfoil's attested keys come in ecdsa-p256, ed25519 and x25519
// only, so the edge makes this key itself.
//
// Lifetime: one key per enclave boot, like an attested key. The first start in a
// boot generates it and writes it 0600 to an in-memory volume only mail-front
// mounts; a restart of the process within the boot reads it back, so the cached
// certificate still pairs with it. It is never written anywhere that outlives the
// boot, and never leaves mail-front.
//
// Endorsement: the attestation names mail-tls but not this key, so mail-tls signs
// a domain-separated statement over the RSA key's SPKI (Statement). A verifier
// that trusts mail-tls from the attestation checks the signature (Verify), then
// checks that the RSA certificate the edge serves has that SPKI. If Tinfoil ships
// an rsa attested-key type, the key moves into attested-keys and this goes away.
package rsatls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Bits is the RSA key size.
const Bits = 3072

// StatementPrefix domain-separates the endorsement from anything else mail-tls
// signs. The "v1" changes if the statement's form ever does.
const StatementPrefix = "fount-mail-edge rsa-tls v1\n"

// FileName is the key's file under the key directory.
const FileName = "rsa-tls.pem"

// LoadOrCreate reads the key from dir, or generates one and writes it there if
// there is none yet. created reports which. A file that isn't an RSA key of Bits
// is an error, not a reason to replace it.
func LoadOrCreate(dir string) (key *rsa.PrivateKey, created bool, err error) {
	path := filepath.Join(dir, FileName)
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		key, err := parse(raw)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", path, err)
		}
		return key, false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	key, err = rsa.GenerateKey(rand.Reader, Bits)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	if err := writeAtomic(dir, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// writeAtomic writes data 0600 and renames it into place, so a crash mid-write
// never leaves a partial key for the next start to trip on.
func writeAtomic(dir, path string, data []byte) error {
	f, err := os.CreateTemp(dir, ".rsa-tls-*") // 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parse(raw []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA key (%T)", anyKey)
	}
	if key.N.BitLen() != Bits {
		return nil, fmt.Errorf("RSA key is %d bits, want %d", key.N.BitLen(), Bits)
	}
	return key, nil
}

// SPKIHash is the hex SHA-256 of a public key's SubjectPublicKeyInfo DER, the
// same form the edge logs for mail-tls.
func SPKIHash(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// Statement is what mail-tls signs: StatementPrefix, then the RSA key's SPKI hash
// in lowercase hex.
func Statement(spkiHash string) []byte { return []byte(StatementPrefix + spkiHash) }

// Endorse signs the statement for rsaPub with the mail-tls key: ECDSA P-256 over
// SHA-256 of the statement, ASN.1 DER, as `openssl dgst -sha256 -verify` reads it.
func Endorse(tlsKey *ecdsa.PrivateKey, rsaPub *rsa.PublicKey) (spkiHash string, sig []byte, err error) {
	spkiHash, err = SPKIHash(rsaPub)
	if err != nil {
		return "", nil, err
	}
	digest := sha256.Sum256(Statement(spkiHash))
	sig, err = ecdsa.SignASN1(rand.Reader, tlsKey, digest[:])
	return spkiHash, sig, err
}

// Verify checks that mail-tls (tlsPub, from the attestation) endorsed the RSA key
// whose SPKI hashes to spkiHash.
func Verify(tlsPub *ecdsa.PublicKey, spkiHash string, sig []byte) error {
	if b, err := hex.DecodeString(spkiHash); err != nil || len(b) != sha256.Size {
		return errors.New("rsatls: SPKI hash isn't 64 hex digits")
	}
	digest := sha256.Sum256(Statement(spkiHash))
	if !ecdsa.VerifyASN1(tlsPub, digest[:], sig) {
		return errors.New("rsatls: endorsement doesn't verify with this mail-tls key")
	}
	return nil
}
