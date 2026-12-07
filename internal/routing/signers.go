package routing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/fount-labs/fount-mail-edge/internal/sendercheck"
)

// An owner proves they read their address with their own mail (no-connect-email
// plan, interface 2). When the edge stores a message for a worker, and the
// message's sender check has a signature that is strong and Covers, from the
// owner's signer, with the worker's address in the To or Cc it signs and a
// signed Date in the window (sendercheck.SignedBy), the From owner is proved.
//
// An owner's signer is their address's domain, or the domain the device recorded
// for them on PUT /routing: Google Workspace without its own DKIM signs as
// <domain>.<n>.gappssmtp.com, Microsoft 365 as <tenant>.onmicrosoft.com. Their own
// domain always counts too, since aligned mail is the stronger proof. A recorded
// signer is kept as a keyed hash, like the address, because a gappssmtp domain
// names the customer's.

const ownerSignerInfo = "fount-mail-edge/v1/owner-signers"

// ErrSigner means a routing request's signers name an address that isn't one of
// its owners, or a domain that isn't one (400).
var ErrSigner = errors.New("routing: bad owner signer")

// ValidSignerDomain reports whether d is a lowercase DNS domain of at least two
// labels, each letters, digits and inner hyphens: what a DKIM d= can be.
func ValidSignerDomain(d string) bool {
	labels := strings.Split(d, ".")
	if len(d) > 253 || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (s *Store) signerHash(domain string) []byte {
	m := hmac.New(sha256.New, s.signerKey)
	m.Write([]byte(domain))
	return m.Sum(nil)
}

// addressDomain is the domain of a normalized address, or "".
func addressDomain(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[i+1:]
	}
	return ""
}

// checkSigners validates a routing request's signers against its owners and
// returns each owner hash's signer hash. A signer that is the owner's own domain
// maps to nil, which clears a recorded one; an owner with no entry isn't in the
// map, and keeps theirs.
func (s *Store) checkSigners(owners []string, signers map[string]string) (map[string][]byte, error) {
	if len(signers) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(signers))
	for addr, domain := range signers {
		addr = normalize(addr)
		if !ValidSignerDomain(domain) || !slices.ContainsFunc(owners, func(o string) bool { return normalize(o) == addr }) {
			return nil, ErrSigner
		}
		h := string(s.keyedHash(addr))
		if _, dup := out[h]; dup {
			return nil, ErrSigner
		}
		if domain == addressDomain(addr) {
			out[h] = nil
			continue
		}
		out[h] = s.signerHash(domain)
	}
	return out, nil
}

// ProveBySender records the proof a stored message carries, if it carries one:
// recipient is the address the edge delivered it to, check its sealed sender
// check. It reports whether the From owner is proved now, and changes nothing
// when they already were. It never affects storing the message.
func (s *Store) ProveBySender(ctx context.Context, recipient string, check []byte) (bool, error) {
	v, ok := sendercheck.Parse(check)
	if !ok || v.From.Error != "" || v.From.Address == "" {
		return false, nil
	}
	base, _, ok := untagged(normalize(recipient))
	if !ok {
		return false, nil
	}
	owner := s.keyedHash(v.From.Address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return false, err
	}
	m, ok := s.data.Mailboxes[hex.EncodeToString(s.MailboxID(base))]
	if !ok || !slices.ContainsFunc(m.OwnerHashes, func(h []byte) bool { return hmac.Equal(h, owner) }) {
		return false, nil
	}
	root := s.rootOf(m)
	i := slices.IndexFunc(root.OwnerState, func(o Owner) bool { return hmac.Equal(o.Hash, owner) })
	if i < 0 {
		return false, nil
	}
	o := root.OwnerState[i]
	if o.ProvedAt > 0 {
		return false, nil
	}
	if !s.signedByOwner(v, o.Signer, recipient) {
		return false, nil
	}
	now := s.now().Unix()
	err := s.update(ctx, []*Mailbox{root}, func(r *Mailbox) {
		state := slices.Clone(r.OwnerState)
		state[i].ProvedAt = now
		r.OwnerState = state
	})
	return err == nil, err
}

// ownerSigner reports whether a DKIM d= domain is the From owner's signer: their
// address's own domain, or the one recorded for them (signer, a keyed hash, or nil).
func (s *Store) ownerSigner(v *sendercheck.Verdict, signer []byte) func(domain string) bool {
	return func(d string) bool {
		return d == v.From.Domain || signer != nil && hmac.Equal(signer, s.signerHash(d))
	}
}

// signedByOwner reports whether v carries the From owner's proof for recipient: a
// signature from their signer that is strong, Covers, and signs recipient in To or
// Cc with a Date in the window (sendercheck.SignedBy).
func (s *Store) signedByOwner(v *sendercheck.Verdict, signer []byte, recipient string) bool {
	is := s.ownerSigner(v, signer)
	return slices.ContainsFunc(v.DKIM, func(sig sendercheck.Signature) bool {
		return is(sig.Domain) && v.SignedBy(sig.Domain, recipient)
	})
}
