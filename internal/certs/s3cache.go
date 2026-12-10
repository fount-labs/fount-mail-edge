package certs

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/store"
)

// Blobs is the subset of the S3 client the certificate cache needs. The real
// s3.Client satisfies it.
type Blobs interface {
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
}

// S3Cache persists the ACME-issued certificate chain in S3 so a crash loop
// within a boot reloads it instead of re-running ACME and burning the Let's
// Encrypt rate limit (design §6).
//
// It stores only the chain, never a private key: the serving keys are the
// per-boot attested mail-tls key and mail-front's per-boot RSA key, neither of
// which is ever written to egress. On Load the cached chain is paired with the
// cache's key, and a chain whose leaf was issued for a different key — a stale
// chain left in S3 by a previous boot, or the other key's chain — is reported as
// a miss, so the edge issues a fresh certificate and overwrites it. Each key type
// has its own object per host (objectKey), overwritten each boot, with no buildup.
type S3Cache struct {
	blobs   Blobs
	pub     crypto.PublicKey // the key the serving cert is bound to
	key     crypto.Signer    // its private half, or nil where it lives in another container
	timeout time.Duration
}

// NewS3Cache builds the cache over blobs, binding cached certs to key.
func NewS3Cache(blobs Blobs, key crypto.Signer) *S3Cache {
	return &S3Cache{blobs: blobs, pub: key.Public(), key: key, timeout: 15 * time.Second}
}

// NewS3ChainCache is NewS3Cache for mail-core, which holds only the public half
// of the key, from mail-front's CSR. Loaded certificates carry no private key.
func NewS3ChainCache(blobs Blobs, pub crypto.PublicKey) *S3Cache {
	return &S3Cache{blobs: blobs, pub: pub, timeout: 15 * time.Second}
}

// objectKey keeps the mail-tls chain where it always was, and the RSA chain
// beside it, so neither overwrites the other.
func (c *S3Cache) objectKey(host string) string {
	return "edge/certs/" + host + keySuffix(c.pub) + ".pem"
}

// keySuffix names a key's type in cache paths: none for ECDSA (mail-tls), ".rsa"
// for RSA.
func keySuffix(pub crypto.PublicKey) string {
	if _, ok := pub.(*rsa.PublicKey); ok {
		return ".rsa"
	}
	return ""
}

// Load returns the cached certificate for host paired with the cache's key, or
// a miss. An absent object, an unreadable chain, and a chain whose leaf doesn't
// match the current key are all misses, which the edge answers by issuing. A failed
// fetch is an error, because the certificate may well be there.
func (c *S3Cache) Load(host string) (*tls.Certificate, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	pemBytes, err := c.blobs.Get(ctx, c.objectKey(host))
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	chain, leaf, err := parseChainPEM(pemBytes)
	if err != nil {
		return nil, false, nil
	}
	if !SameKey(leaf.PublicKey, c.pub) {
		return nil, false, nil // a prior boot's chain, or another key's; this boot holds a different key
	}
	cert := &tls.Certificate{Certificate: chain, Leaf: leaf}
	if c.key != nil {
		cert.PrivateKey = c.key
	}
	return cert, true, nil
}

// SameKey reports whether a and b are the same public key, of any type.
func SameKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && b != nil && eq.Equal(b)
}

// Store writes the certificate chain (no key) for host, overwriting any prior
// boot's chain for the same key type.
func (c *S3Cache) Store(host string, cert *tls.Certificate) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	return c.blobs.Put(ctx, c.objectKey(host), encodeChainPEM(cert))
}
