package routing

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"slices"
)

// QueueNotice queues a notice of kind to owner directly: NoticeOwnerProof as an
// edge before the no-connect release did for every new owner, so the tests can
// check one still queued is dropped unsent.
func QueueNotice(s *Store, mailboxID []byte, kind NoticeKind, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.data.Mailboxes[hex.EncodeToString(mailboxID)]
	if !ok {
		return ErrNoMailbox
	}
	root := s.rootOf(m)
	h := s.keyedHash(owner)
	i := slices.IndexFunc(root.OwnerState, func(o Owner) bool { return hmac.Equal(o.Hash, h) })
	if i < 0 {
		return ErrNoMailbox
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	n := Notice{ID: hex.EncodeToString(id), Kind: kind, ToHash: h, To: root.OwnerState[i].Sealed,
		Worker: slices.Clone(mailboxID), CreatedAt: s.now().Unix()}
	return s.update(context.Background(), []*Mailbox{root}, func(r *Mailbox) {
		r.Notices = append(slices.Clone(r.Notices), n)
	})
}

// WriteCoordinator records c as is, unchecked, the way an older release or
// anything else holding the routing data key could.
func WriteCoordinator(s *Store, c Coordinator) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Coordinator = &c
	return s.persist(context.Background())
}
