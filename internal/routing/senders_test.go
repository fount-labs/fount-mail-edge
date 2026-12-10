package routing_test

import (
	"context"
	"crypto/hmac"
	"errors"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/routing"
)

// setWithSenders writes owners with senders among them, as the coordinator does.
func (f *ownerFixture) setWithSenders(t *testing.T, version uint64, owners, senders []string) {
	t.Helper()
	if err := f.s.SetOwners(context.Background(), f.id, version, owners, nil, senders); err != nil {
		t.Fatalf("SetOwners v%d %v senders %v: %v", version, owners, senders, err)
	}
}

func (f *ownerFixture) isSender(t *testing.T, addr string) bool {
	t.Helper()
	m, _ := f.s.Snapshot(f.id)
	for _, o := range m.OwnerState {
		if hmac.Equal(o.Hash, f.hash(addr)) {
			return o.Sender
		}
	}
	t.Fatalf("%s isn't an owner", addr)
	return false
}

func noticesTo(ns []routing.PendingNotice, to string) []routing.PendingNotice {
	var out []routing.PendingNotice
	for _, n := range ns {
		if n.To == to {
			out = append(out, n)
		}
	}
	return out
}

// drain clears the queue, as the send path would.
func (f *ownerFixture) drain(t *testing.T) {
	t.Helper()
	for _, n := range pending(t, f.s) {
		if err := f.s.NoticeSent(context.Background(), n.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// A firm's clients are senders: the owner hears about each one, and no client
// hears about another, though each is proved and mailable like an owner.
func TestSendersGetNoOwnerNotices(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	f.prove(t, "jane@example.com")

	f.setWithSenders(t, 2, []string{"jane@example.com", "ann@client.com"}, []string{"Ann@Client.com"})
	if n, ok := find(pending(t, f.s), routing.NoticeNewOwner, "jane@example.com"); !ok || n.About != "ann@client.com" {
		t.Fatalf("jane wasn't told about ann: %+v", pending(t, f.s))
	}
	if !f.isSender(t, "ann@client.com") || f.isSender(t, "jane@example.com") {
		t.Fatal("sender flags not stored")
	}
	f.prove(t, "ann@client.com")
	if !f.s.OwnerProven(f.id, f.hash("ann@client.com")) {
		t.Fatal("a sender's own mail didn't prove them")
	}
	f.drain(t)

	f.setWithSenders(t, 3, []string{"jane@example.com", "ann@client.com", "bo@other.com"}, []string{"ann@client.com", "bo@other.com"})
	ns := pending(t, f.s)
	if got := noticesTo(ns, "ann@client.com"); len(got) != 0 {
		t.Fatalf("a sender was told about another: %+v", got)
	}
	if n, ok := find(ns, routing.NoticeNewOwner, "jane@example.com"); !ok || n.About != "bo@other.com" || len(ns) != 1 {
		t.Fatalf("queued %+v, want one notice to jane about bo", ns)
	}
	f.drain(t)

	// Removing a proved sender doesn't tell them either.
	f.setWithSenders(t, 4, []string{"jane@example.com", "bo@other.com"}, []string{"bo@other.com"})
	if ns := pending(t, f.s); len(ns) != 0 {
		t.Fatalf("removing a sender queued %+v", ns)
	}
	if f.s.OwnerProven(f.id, f.hash("ann@client.com")) {
		t.Fatal("a removed sender is still proven")
	}
}

// A later write flips an address between sender and owner. One write that
// makes an owner a sender and adds someone still tells them; the next doesn't.
func TestSenderFlagFlips(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	f.prove(t, "jane@example.com")
	f.setWithSenders(t, 2, []string{"jane@example.com", "ann@client.com"}, []string{"ann@client.com"})
	f.prove(t, "ann@client.com")
	f.drain(t)

	// Sender to owner, with no senders field: ann hears about bob.
	f.set(t, f.id, 3, "jane@example.com", "ann@client.com", "bob@example.com")
	if f.isSender(t, "ann@client.com") {
		t.Fatal("a write without senders left ann a sender")
	}
	if n, ok := find(pending(t, f.s), routing.NoticeNewOwner, "ann@client.com"); !ok || n.About != "bob@example.com" {
		t.Fatalf("ann, now an owner, wasn't told about bob: %+v", pending(t, f.s))
	}
	f.drain(t)

	// Owner to sender in the write that adds cy: ann is still told this once.
	f.setWithSenders(t, 4, []string{"jane@example.com", "ann@client.com", "bob@example.com", "cy@example.com"}, []string{"ann@client.com"})
	if !f.isSender(t, "ann@client.com") {
		t.Fatal("ann didn't become a sender")
	}
	if n, ok := find(pending(t, f.s), routing.NoticeNewOwner, "ann@client.com"); !ok || n.About != "cy@example.com" {
		t.Fatalf("the write that made ann a sender hid cy from her: %+v", pending(t, f.s))
	}
	f.drain(t)

	f.setWithSenders(t, 5, []string{"jane@example.com", "ann@client.com", "bob@example.com", "cy@example.com", "dee@example.com"}, []string{"ann@client.com"})
	if got := noticesTo(pending(t, f.s), "ann@client.com"); len(got) != 0 {
		t.Fatalf("ann, a sender, was told: %+v", got)
	}
	if _, ok := find(pending(t, f.s), routing.NoticeNewOwner, "jane@example.com"); !ok {
		t.Fatal("jane wasn't told about dee")
	}
}

func TestSenderFlagChangeIsWrittenAtTheStoredVersion(t *testing.T) {
	f := newOwnerFixture(t)
	owners := []string{"jane@example.com", "ann@client.com"}
	f.setWithSenders(t, 1, owners, nil)
	f.setWithSenders(t, 1, owners, []string{"ann@client.com"})
	if !f.isSender(t, "ann@client.com") {
		t.Fatal("a resend that changed only the sender flag wasn't written")
	}
	f.setWithSenders(t, 1, owners, nil)
	if f.isSender(t, "ann@client.com") {
		t.Fatal("a resend without senders didn't clear the flag")
	}
}

func TestSenderMustBeAnOwner(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	before, _ := f.s.Snapshot(f.id)
	err := f.s.SetOwners(context.Background(), f.id, 2, []string{"jane@example.com"}, nil, []string{"ann@client.com"})
	if !errors.Is(err, routing.ErrSender) {
		t.Fatalf("sender not in owners: %v, want ErrSender", err)
	}
	if after, _ := f.s.Snapshot(f.id); after.RoutingVersion != before.RoutingVersion || len(after.OwnerState) != 1 {
		t.Fatal("a refused write changed the owners")
	}
}
