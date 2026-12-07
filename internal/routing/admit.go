package routing

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/sendercheck"
	"github.com/fount-labs/fount-mail-edge/internal/store"
)

// An email agent takes mail only from its owners (Fount email-only-agents plan,
// E1). Its owners are its record's OwnerHashes, the list PUT /routing writes; a
// message is theirs when its From is one of them and it carries the same proof
// that proves an owner (signers.go): a signature from the owner's signer that is
// strong, Covers, and signs the agent's address in To or Cc with a Date in the
// window. Anything else is refused during delivery, so a stranger's own server
// tells them and nothing is stored.
//
// An owner's mail to a paused agent (Paused, set by POST /pause or POST
// /coordinator/pause) is refused too, so their own server tells them it's paused.
// The owner check comes first: a stranger learns only that the address takes mail
// from its owners, not whether the agent is paused. A lapsed agent isn't paused
// here: its mail is held until the lapse hold ends (Status), and the coordinator
// runs it once the account is paid.
//
// Exempt, because the edge or the account relies on them:
//
//   - A handle's own record, the base address (Root empty). It isn't an agent:
//     it holds the mailbox key, passkey and renewal, and keeps today's behaviour.
//     A handle record under the coordinator is gated anyway: the coordinator runs
//     jobs from the mailboxes it enrolls, and an agent made before 2026-11-20
//     could be the bare handle.
//   - "fount+<token>" owner-proof replies never get here: ProofIntake takes them
//     before the store.
//   - A recipient no record claims: the store refuses it as no such user.

// AdmitSender is the store's SenderGate (store.WithSenderGate): nil to store the
// message, store.ErrSenderRefused when recipient is an agent and the message isn't
// from a proved owner, and store.ErrSenderUnchecked when the check couldn't run or
// DNS failed for one of the owner's signatures, so the sender retries. An owner's
// mail to a paused agent is store.ErrAgentPaused.
func (s *Store) AdmitSender(ctx context.Context, recipient string, check []byte) error {
	if _, ok := proofTag(recipient); ok {
		return nil
	}
	recipient = normalize(recipient)
	base, _, ok := untagged(recipient)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return store.ErrSenderUnchecked
	}
	err := s.admit(recipient, base, check)
	if !errors.Is(err, store.ErrSenderRefused) && !errors.Is(err, store.ErrAgentPaused) {
		return err
	}
	// Only this instance's own lost writes mark its copy stale, so during a deploy
	// another instance's PUT /routing (a new owner, a resume) would otherwise be
	// refused here for good. Reload before a permanent refusal, at most once per
	// refusalRecheck, counting failed attempts, so an S3 outage doesn't make every
	// refusal a GET under s.mu. A failed reload answers from the copy in hand.
	//
	// A copy under refusalRecheck old answers from memory, so a write on another
	// instance in that last second can still be refused here for good: a new
	// owner, or a resume, within a second of it. That's accepted. Answering 451
	// instead doesn't work: every message stored here refreshes loadedAt (its
	// write proves the copy current), so on a busy edge the copy is nearly always
	// young and strangers' signed mail would retry for days instead of bouncing.
	// And the gap closes by itself: this instance's next write conflicts with the
	// other's and reloads.
	now := s.now()
	if now.Sub(s.loadedAt) < refusalRecheck || now.Sub(s.reloadTriedAt) < refusalRecheck {
		return err
	}
	s.reloadTriedAt = now
	rctx, cancel := context.WithTimeout(ctx, refusalReloadTimeout)
	defer cancel()
	if lerr := s.load(rctx); lerr != nil {
		log.Printf("routing: reload before refusing: %v", lerr)
		return err
	}
	s.stale = false
	return s.admit(recipient, base, check)
}

// refusalRecheck is how old the routing copy, or the last attempt to reload it,
// must be before a refusal reloads it, so a run of strangers' mail reloads at
// most once a second.
const refusalRecheck = time.Second

// refusalReloadTimeout bounds a refusal's reload, which holds s.mu.
const refusalReloadTimeout = 2 * time.Second

// AdmitSequence is NextSequence for a message the gate admitted: it decides the
// gate again on the copy it spends the sequence from, under the same lock, so a
// reload or an owner change between the gate and the sequence can't store a
// message the current copy refuses (store.AdmittingDirectory).
func (s *Store) AdmitSequence(ctx context.Context, mailboxID []byte, recipient string, check []byte) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(ctx); err != nil {
		return 0, err
	}
	if err := s.decide(recipient, check); err != nil {
		return 0, err
	}
	return s.nextSequence(ctx, mailboxID)
}

// decide is the gate on the copy in hand, for any recipient. Caller holds s.mu.
func (s *Store) decide(recipient string, check []byte) error {
	if _, ok := proofTag(recipient); ok {
		return nil
	}
	recipient = normalize(recipient)
	base, _, ok := untagged(recipient)
	if !ok {
		return nil
	}
	return s.admit(recipient, base, check)
}

// admit decides AdmitSender on the copy in hand. Caller holds s.mu.
func (s *Store) admit(recipient, base string, check []byte) error {
	m, ok := s.data.Mailboxes[hex.EncodeToString(s.MailboxID(base))]
	if !ok || len(m.Root) == 0 && !m.Coordinated {
		return nil
	}
	v, ok := sendercheck.Parse(check)
	switch {
	case !ok && sendercheck.Unreadable(check):
		return store.ErrSenderRefused
	case !ok:
		return store.ErrSenderUnchecked
	case v.From.Error != "" || v.From.Address == "":
		return store.ErrSenderRefused
	}
	owner := s.keyedHash(v.From.Address)
	if !slices.ContainsFunc(m.OwnerHashes, func(h []byte) bool { return hmac.Equal(h, owner) }) {
		return store.ErrSenderRefused
	}
	var signer []byte
	root := s.rootOf(m)
	if i := slices.IndexFunc(root.OwnerState, func(o Owner) bool { return hmac.Equal(o.Hash, owner) }); i >= 0 {
		signer = root.OwnerState[i].Signer
	}
	if s.signedByOwner(v, signer, recipient) {
		if m.Paused {
			return store.ErrAgentPaused
		}
		return nil
	}
	is := s.ownerSigner(v, signer)
	if slices.ContainsFunc(v.DKIM, func(sig sendercheck.Signature) bool { return is(sig.Domain) && sig.Temporary() }) {
		return store.ErrSenderUnchecked
	}
	return store.ErrSenderRefused
}
