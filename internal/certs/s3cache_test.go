package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/store"
)

// memBlobs is an in-memory stand-in for the S3 client the cache writes to.
type memBlobs struct {
	mu  sync.Mutex
	m   map[string][]byte
	err error // when set, Get/Put fail (the transient-S3 path)
}

func newMemBlobs() *memBlobs { return &memBlobs{m: map[string][]byte{}} }

func (b *memBlobs) Put(_ context.Context, key string, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	b.m[key] = append([]byte(nil), data...)
	return nil
}

func (b *memBlobs) Get(_ context.Context, key string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return nil, b.err
	}
	v, ok := b.m[key]
	if !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

// selfSigned builds a tls.Certificate for key, the shape ACME issuance returns.
func selfSigned(t *testing.T, key crypto.Signer, host string) *tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const cacheHost = "mail-edge.fount.sh"

// A stored chain reloads paired with the attested key, and the S3 object holds
// only the public chain — never the private key.
func TestS3CacheRoundTrip(t *testing.T) {
	key := newKey(t)
	blobs := newMemBlobs()
	c := NewS3Cache(blobs, key)

	if err := c.Store(cacheHost, selfSigned(t, key, cacheHost)); err != nil {
		t.Fatalf("Store: %v", err)
	}

	// The cached object is the chain only: no private key leaves the enclave.
	var stored []byte
	for _, v := range blobs.m {
		stored = v
	}
	if strings.Contains(string(stored), "PRIVATE KEY") {
		t.Fatal("cached object contains a private key; the cache must store the chain only")
	}
	if !strings.Contains(string(stored), "CERTIFICATE") {
		t.Fatal("cached object has no certificate")
	}

	cert, ok, err := c.Load(cacheHost)
	if err != nil || !ok {
		t.Fatalf("Load after Store: ok=%v err=%v", ok, err)
	}
	if cert.PrivateKey != key {
		t.Fatal("loaded cert not paired with the attested key")
	}
	if cert.Leaf == nil || len(cert.Certificate) != 1 {
		t.Fatalf("loaded cert malformed: leaf=%v chain=%d", cert.Leaf, len(cert.Certificate))
	}
}

// A chain cached by a previous boot (bound to a different key) is a miss, so the
// edge issues a fresh certificate for the current attested key.
func TestS3CacheRejectsForeignKey(t *testing.T) {
	oldKey := newKey(t)
	blobs := newMemBlobs()
	// A prior boot stored a chain for its own key.
	if err := NewS3Cache(blobs, oldKey).Store(cacheHost, selfSigned(t, oldKey, cacheHost)); err != nil {
		t.Fatal(err)
	}
	// This boot holds a different attested key.
	newBootKey := newKey(t)
	if _, ok, err := NewS3Cache(blobs, newBootKey).Load(cacheHost); ok || err != nil {
		t.Fatalf("a chain bound to a previous boot's key: ok=%v err=%v", ok, err)
	}
}

// An absent object is a clean miss, so the edge issues. A transient S3 error is not,
// because the certificate may be there, and issuing would burn a slot.
func TestS3CacheMisses(t *testing.T) {
	key := newKey(t)
	if _, ok, err := NewS3Cache(newMemBlobs(), key).Load(cacheHost); ok || err != nil {
		t.Fatalf("empty cache: ok=%v err=%v", ok, err)
	}
	blobs := newMemBlobs()
	blobs.err = errors.New("s3 unavailable")
	if _, ok, err := NewS3Cache(blobs, key).Load(cacheHost); ok || err == nil {
		t.Fatalf("transient S3 error: ok=%v err=%v", ok, err)
	}
}

// mail-tls's chain and the RSA key's chain live side by side, each loads only
// for its own key, and neither overwrites the other. mail-core's chain-only
// caches, built from the CSRs' public keys, see the same.
func TestS3CacheKeepsEachKeysChainApart(t *testing.T) {
	ecKey := newKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	blobs := newMemBlobs()
	ec, rs := NewS3Cache(blobs, ecKey), NewS3Cache(blobs, rsaKey)
	if err := ec.Store(cacheHost, selfSigned(t, ecKey, cacheHost)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := rs.Load(cacheHost); ok || err != nil {
		t.Fatalf("the RSA cache served mail-tls's chain: ok=%v err=%v", ok, err)
	}
	if err := rs.Store(cacheHost, selfSigned(t, rsaKey, cacheHost)); err != nil {
		t.Fatal(err)
	}
	if len(blobs.m) != 2 {
		t.Fatalf("%d objects, want one per key", len(blobs.m))
	}
	if _, ok := blobs.m["edge/certs/"+cacheHost+".pem"]; !ok {
		t.Fatal("mail-tls's chain moved from its object")
	}

	for name, c := range map[string]struct {
		cache *S3Cache
		pub   crypto.PublicKey
	}{
		"ecdsa":       {ec, &ecKey.PublicKey},
		"rsa":         {rs, &rsaKey.PublicKey},
		"ecdsa chain": {NewS3ChainCache(blobs, &ecKey.PublicKey), &ecKey.PublicKey},
		"rsa chain":   {NewS3ChainCache(blobs, &rsaKey.PublicKey), &rsaKey.PublicKey},
	} {
		cert, ok, err := c.cache.Load(cacheHost)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
		if !SameKey(cert.Leaf.PublicKey, c.pub) {
			t.Fatalf("%s loaded the other key's chain", name)
		}
	}

	// An RSA chain written where mail-tls's belongs is a miss, not served.
	blobs.m["edge/certs/"+cacheHost+".pem"] = blobs.m["edge/certs/"+cacheHost+".rsa.pem"]
	if _, ok, err := ec.Load(cacheHost); ok || err != nil {
		t.Fatalf("mail-tls's cache served an RSA chain: ok=%v err=%v", ok, err)
	}
}
