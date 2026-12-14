package routing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"log"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/generation"
)

// Coordinator is the newest Cloud coordinator generation the edge has seen
// (fount launch-plan decision 18): the generation number and that generation's
// request-signing key, both from a certificate the Cloud vault signed. It is
// kept in the routing object, so it survives a reboot and a newer edge can't
// fall back to an older generation. There is one at a time, for every mailbox
// enrolled under a coordinator.
//
// Certificate is the whole signed certificate, and every load verifies it
// against COORDINATOR_AUTHORITY_KEY (verifyCoordinator). Generation and Key
// alone were trusted as stored, so anything that once wrote them, such as an
// older release trusting another authority key, held the coordinator for good
// (security review 2026-12-14, C1).
type Coordinator struct {
	Generation  uint64 `json:"generation"`
	Key         []byte `json:"key"` // Ed25519 public key
	Certificate string `json:"certificate,omitempty"`
}

// MaxGenerationStep is the furthest one certificate moves a recorded
// generation. The vault moves it by one per coordinator boot, and boots at
// most one every 10 minutes after a burst of 4, and every boot presents
// itself here, so 1024 is a week of boots that all failed to reach the edge.
// Without a bound, one certificate for generation 2^64-1 would leave no
// successor; with it, getting there takes 2^54 certificates. With no
// generation recorded any verified one is taken.
const MaxGenerationStep = 1024

// The generation errors the Device API tells apart.
var (
	// ErrStaleGeneration means a newer coordinator generation has spoken.
	ErrStaleGeneration = errors.New("routing: stale coordinator generation")
	// ErrGenerationConflict means a certificate names a different key for the
	// current generation. One generation has one key.
	ErrGenerationConflict = errors.New("routing: generation already has another key")
	// ErrNotCoordinated means the mailbox isn't enrolled under a coordinator.
	ErrNotCoordinated = errors.New("routing: mailbox is not under a coordinator")
	// ErrCoordinated means a device key or passkey tried to change a mailbox
	// enrolled under a coordinator, which only the coordinator's key may.
	ErrCoordinated = errors.New("routing: mailbox is under a coordinator")
	// ErrGenerationJump means a certificate moves the generation more than
	// MaxGenerationStep past the recorded one.
	ErrGenerationJump = errors.New("routing: certificate moves the generation too far")
	// ErrBadCertificate means a certificate doesn't verify against the
	// authority key, or there is none.
	ErrBadCertificate = errors.New("routing: generation certificate does not verify")
)

// WithCoordinatorAuthority sets COORDINATOR_AUTHORITY_KEY, the Cloud vault's
// key that signs generation certificates. Without it no coordinator is
// recorded or loaded.
func WithCoordinatorAuthority(k ed25519.PublicKey) Option {
	return func(s *Store) { s.authority = bytes.Clone(k) }
}

// verifyCoordinator drops a loaded coordinator whose certificate is missing,
// doesn't verify, or names another generation or key than the record. The
// mailboxes stay enrolled: their device keys stay refused, and the
// coordinator's calls answer unknown_generation until it presents its
// certificate again, which the coordinator does on that answer. Mail keeps
// arriving meanwhile.
func (s *Store) verifyCoordinator(data *Data) {
	c := data.Coordinator
	if c == nil {
		return
	}
	cert, err := generation.Verify(c.Certificate, s.authority)
	if err == nil && (cert.Generation != c.Generation || !bytes.Equal(cert.Key, c.Key)) {
		err = errors.New("certificate doesn't match the record")
	}
	if err != nil {
		log.Printf("routing: dropping coordinator generation %d: %v; it must present its certificate again", c.Generation, err)
		data.Coordinator = nil
	}
}

// coordinatorCert verifies a certificate for recording.
func (s *Store) coordinatorCert(token string) (generation.Cert, error) {
	c, err := generation.Verify(token, s.authority)
	if err != nil {
		return generation.Cert{}, errors.Join(ErrBadCertificate, err)
	}
	return c, nil
}

// CurrentCoordinator returns the newest generation and its key, or ok=false if
// no coordinator has enrolled.
func (s *Store) CurrentCoordinator() (gen uint64, key ed25519.PublicKey, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.data.Coordinator
	if c == nil {
		return 0, nil, false
	}
	return c.Generation, append(ed25519.PublicKey(nil), c.Key...), true
}

// Coordinated reports whether a mailbox is enrolled under a coordinator, so its
// per-mailbox operations must name the current generation.
func (s *Store) Coordinated(mailboxID []byte) bool {
	m, ok := s.Snapshot(mailboxID)
	return ok && m.Coordinated
}

// AdvanceCoordinator records a generation certificate, which must verify
// (ErrBadCertificate). A lower generation is ErrStaleGeneration, the same
// generation with another key is ErrGenerationConflict, one too far ahead is
// ErrGenerationJump, and the current one again changes nothing.
func (s *Store) AdvanceCoordinator(ctx context.Context, certificate string) error {
	cert, err := s.coordinatorCert(certificate)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return err
	}
	changed, err := s.checkGeneration(cert.Generation, cert.Key)
	if err != nil || !changed {
		return err
	}
	prev := s.data.Coordinator
	s.data.Coordinator = newCoordinator(cert, certificate)
	if err := s.persist(ctx); err != nil {
		s.data.Coordinator = prev
		return err
	}
	return nil
}

// EnrollCoordinator puts a mailbox under the certificate's coordinator
// generation, after AdvanceCoordinator's checks, in one write. ErrNoMailbox if
// it's absent.
func (s *Store) EnrollCoordinator(ctx context.Context, mailboxID []byte, certificate string) error {
	cert, err := s.coordinatorCert(certificate)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return err
	}
	m, ok := s.data.Mailboxes[hex.EncodeToString(mailboxID)]
	if !ok {
		return ErrNoMailbox
	}
	changed, err := s.checkGeneration(cert.Generation, cert.Key)
	if err != nil {
		return err
	}
	if !changed && m.Coordinated && !m.holdsDeviceAuthority() {
		return nil
	}
	prevCoord, prevMb := s.data.Coordinator, *m
	if changed {
		s.data.Coordinator = newCoordinator(cert, certificate)
	}
	m.Coordinated = true
	// The coordinator is now the mailbox's only authority (security review
	// 2026-11-19, H1): the owner-change key and passkey a device registered
	// are dropped, so a device that kept them, or a synced passkey, can't
	// re-own, pause or recover the mailbox. Enrolling again clears what an
	// older edge left.
	m.OwnerChangeKey, m.PasskeyKey = nil, nil
	s.touch(m)
	if err := s.persist(ctx); err != nil {
		s.data.Coordinator, *m = prevCoord, prevMb
		return err
	}
	return nil
}

// holdsDeviceAuthority reports whether a device-held key other than the
// address and mailbox keys is still registered on m.
func (m *Mailbox) holdsDeviceAuthority() bool {
	return len(m.OwnerChangeKey) > 0 || len(m.PasskeyKey) > 0
}

func newCoordinator(c generation.Cert, certificate string) *Coordinator {
	return &Coordinator{Generation: c.Generation, Key: bytes.Clone(c.Key), Certificate: certificate}
}

// checkGeneration reports whether gen/key moves the coordinator on. Caller holds
// s.mu.
func (s *Store) checkGeneration(gen uint64, key []byte) (bool, error) {
	c := s.data.Coordinator
	switch {
	case c == nil:
		return true, nil
	case gen > c.Generation && gen-c.Generation > MaxGenerationStep:
		return false, ErrGenerationJump
	case gen > c.Generation:
		return true, nil
	case gen < c.Generation:
		return false, ErrStaleGeneration
	case !bytes.Equal(c.Key, key):
		return false, ErrGenerationConflict
	}
	return false, nil
}

// DefaultLapseHold is how long a mailbox paused for lapse keeps receiving mail
// past its entitlement's expiry (fount launch-plan decision 11: held for 30
// days, then it bounces).
const DefaultLapseHold = 30 * 24 * time.Hour

// WithLapseHold sets how long a lapsed mailbox holds mail past its entitlement's
// expiry. A value <= 0 is DefaultLapseHold.
func WithLapseHold(d time.Duration) Option {
	return func(s *Store) {
		if d > 0 {
			s.lapseHold = d
		}
	}
}

// SetLapsed pauses or resumes a mailbox for a lapsed payment. The coordinator
// sets it when the past_due grace ends. While it's set, SMTP holds the
// mailbox's mail instead of bouncing it, until the entitlement's expiry plus the
// hold, and the mailbox can't send. Its reads still work, so the account can
// export. ErrNoMailbox if the mailbox is absent.
func (s *Store) SetLapsed(ctx context.Context, mailboxID []byte, lapsed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return err
	}
	m, ok := s.data.Mailboxes[hex.EncodeToString(mailboxID)]
	if !ok {
		return ErrNoMailbox
	}
	if m.Lapsed == lapsed {
		return nil
	}
	now := s.now().Unix()
	return s.update(ctx, []*Mailbox{m}, func(m *Mailbox) { m.Lapsed, m.LapsedAt = lapsed, now })
}

// Lapse reports whether a mailbox is paused for lapse, and until when (unix) it
// holds mail: 0 if its entitlement has no expiry.
func (s *Store) Lapse(mailboxID []byte) (lapsed bool, holdUntil int64) {
	m, ok := s.Snapshot(mailboxID)
	if !ok || !m.Lapsed {
		return false, 0
	}
	return true, s.holdUntil(&m)
}

// holdUntil is when a lapsed mailbox stops holding mail. It counts from the
// entitlement's expiry, not from when the lapse was set, so setting it again
// can't stretch the hold.
func (s *Store) holdUntil(m *Mailbox) int64 {
	if m.EntitlementExp == 0 {
		return 0
	}
	return m.EntitlementExp + int64(s.lapseHold/time.Second)
}

// ErrSameSigningKey means a rotation named the key the mailbox already has.
var ErrSameSigningKey = errors.New("routing: that is already the mailbox's signing key")

// RotateSigningKey replaces a coordinated mailbox's address signing key
// (decision 25: removing a team admin rotates it). The old key stops verifying
// at once, on every route that takes the address key, /send among them. Only the
// address key changes; the mailbox key, owner-change key and passkey stay.
// ErrNoMailbox if the mailbox is absent, ErrNotCoordinated if it isn't enrolled.
func (s *Store) RotateSigningKey(ctx context.Context, mailboxID []byte, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("routing: signing key must be 32 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return err
	}
	m, ok := s.data.Mailboxes[hex.EncodeToString(mailboxID)]
	switch {
	case !ok:
		return ErrNoMailbox
	case !m.Coordinated:
		return ErrNotCoordinated
	case bytes.Equal(m.SigningKey, key):
		return ErrSameSigningKey
	}
	return s.update(ctx, []*Mailbox{m}, func(m *Mailbox) { m.SigningKey = bytes.Clone(key) })
}

// ErrSameDecryptionKey means a rotation named the key the mailbox already has.
var ErrSameDecryptionKey = errors.New("routing: that is already the mailbox's decryption key")

// RotateDecryptionKey replaces a coordinated mailbox's X25519 decryption key
// (security review 2026-11-19, M1: removing a team admin, who could have read
// the old private key, rotates it). Mail stored from now on seals to the new
// key; mail already stored stays sealed to the old one, which the coordinator
// keeps. ErrNoMailbox if the mailbox is absent, ErrNotCoordinated if it isn't
// enrolled.
func (s *Store) RotateDecryptionKey(ctx context.Context, mailboxID, key []byte) error {
	if len(key) != 32 {
		return errors.New("routing: decryption key must be 32 bytes")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return err
	}
	m, ok := s.data.Mailboxes[hex.EncodeToString(mailboxID)]
	switch {
	case !ok:
		return ErrNoMailbox
	case !m.Coordinated:
		return ErrNotCoordinated
	case bytes.Equal(m.DecryptionKey, key):
		return ErrSameDecryptionKey
	}
	return s.update(ctx, []*Mailbox{m}, func(m *Mailbox) { m.DecryptionKey = bytes.Clone(key) })
}
