package certs

import (
	"crypto"
	"crypto/tls"
	"os"
	"path/filepath"
)

// DiskCache is a development stand-in for the production cache (S3Cache, design
// §6). It writes the issued chain + key as PEM under dir. NOT for production:
// the enclave's root is read-only and tmpfs doesn't survive a boot, so
// production backs Cache with S3Cache instead (chain only, paired with the
// attested key on load).
type DiskCache struct{ dir, suffix string }

func NewDiskCache(dir string) *DiskCache { return &DiskCache{dir: dir} }

// For is the cache for pub's key type, kept apart from the other's files as
// S3Cache keeps its objects apart.
func (d *DiskCache) For(pub crypto.PublicKey) *DiskCache {
	return &DiskCache{dir: d.dir, suffix: keySuffix(pub)}
}

func (d *DiskCache) paths(host string) (cert, key string) {
	return filepath.Join(d.dir, host+d.suffix+".cert.pem"), filepath.Join(d.dir, host+d.suffix+".key.pem")
}

func (d *DiskCache) Load(host string) (*tls.Certificate, bool, error) {
	certPath, keyPath := d.paths(host)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, false, nil
	}
	return &cert, true, nil
}

func (d *DiskCache) Store(host string, cert *tls.Certificate) error {
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	certPath, keyPath := d.paths(host)
	certPEM, keyPEM, err := encodePEM(cert)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600)
}
