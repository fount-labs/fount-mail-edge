package routing_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/routing"
	"github.com/fount-labs/fount-mail-edge/internal/sendercheck"
)

const worker = "smith@fountbox.com"

func (f *ownerFixture) proveBy(t *testing.T, recipient string, check []byte) bool {
	t.Helper()
	ok, err := f.s.ProveBySender(context.Background(), recipient, check)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestSignedMailProvesTheOwner(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "Jane@Example.com")
	if !f.proveBy(t, worker, signedMail("Jane@example.com", "Smith@FountBox.com", "example.com")) {
		t.Fatal("signed mail from an owner didn't prove them")
	}
	if !f.s.OwnerProven(f.id, f.hash("jane@example.com")) {
		t.Fatal("not proven")
	}
	before := bytes.Clone(f.blobs.objs[routing.ObjectKey])
	if f.proveBy(t, worker, signedMail("jane@example.com", worker, "example.com")) {
		t.Fatal("an owner already proved was proved again")
	}
	if !bytes.Equal(before, f.blobs.objs[routing.ObjectKey]) {
		t.Fatal("a second proof rewrote routing data")
	}
	f.s = f.reload(t)
	if !f.s.OwnerProven(f.id, f.hash("jane@example.com")) {
		t.Fatal("proof lost on reload")
	}
}

// Mail to a reply-tagged address proves too, when the tagged address is signed.
func TestSignedMailToATaggedAddressProves(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	if !f.proveBy(t, "smith+t1@fountbox.com", signedMail("jane@example.com", "smith+t1@fountbox.com", "example.com")) {
		t.Fatal("signed reply didn't prove")
	}
}

func TestMailThatDoesntProve(t *testing.T) {
	stale, ahead := int64(-sendercheck.MaxDateAge.Seconds()-1), int64(sendercheck.MaxDateAhead.Seconds()+1)
	jane := func(change func(*sendercheck.Verdict)) []byte {
		return check(func(v *sendercheck.Verdict) {
			v.From = sendercheck.From{Address: "jane@example.com", Domain: "example.com"}
			v.Headers.To = []string{worker}
			v.DKIM[0].Domain = "example.com"
			change(v)
		})
	}
	for name, c := range map[string][]byte{
		"unsigned":                   jane(func(v *sendercheck.Verdict) { v.DKIM = []sendercheck.Signature{} }),
		"another domain's signature": signedMail("jane@example.com", worker, "example.org"),
		"a failed signature":         jane(func(v *sendercheck.Verdict) { v.DKIM[0].Result = "fail" }),
		"a body length tag":          jane(func(v *sendercheck.Verdict) { v.DKIM[0].BodyLength = true }),
		"a testing key":              jane(func(v *sendercheck.Verdict) { v.DKIM[0].Testing = true }),
		"a weak key":                 jane(func(v *sendercheck.Verdict) { v.DKIM[0].Algorithm, v.DKIM[0].KeyBits = "rsa-sha256", 512 }),
		"from someone not an owner":  signedMail("mallory@example.com", worker, "example.com"),
		"to another worker":          signedMail("jane@example.com", "ap.smith@fountbox.com", "example.com"),
		"the worker in an unsigned Cc": jane(func(v *sendercheck.Verdict) {
			v.Headers.To, v.Headers.Cc = []string{"bob@example.com"}, []string{worker}
			v.DKIM[0].Covers, v.DKIM[0].Unsigned = false, []string{"cc", "message-id"}
		}),
		"the worker only in Bcc":    jane(func(v *sendercheck.Verdict) { v.Headers.To = []string{"bob@example.com"} }),
		"a stale date (a replay)":   jane(func(v *sendercheck.Verdict) { v.DateSkewSeconds = &stale }),
		"a date too far ahead":      jane(func(v *sendercheck.Verdict) { v.DateSkewSeconds = &ahead }),
		"no single date":            jane(func(v *sendercheck.Verdict) { v.DateSkewSeconds = nil }),
		"no single From":            jane(func(v *sendercheck.Verdict) { v.From = sendercheck.From{Error: "2 From fields"} }),
		"a check that couldn't run": sendercheck.Failed("the edge couldn't check the sender"),
		"not a check":               []byte("nope"),
	} {
		t.Run(name, func(t *testing.T) {
			f := newOwnerFixture(t)
			f.set(t, f.id, 1, "jane@example.com")
			if f.proveBy(t, worker, c) || f.s.OwnerProven(f.id, f.hash("jane@example.com")) {
				t.Fatal("proved")
			}
		})
	}
	// Mail to a worker the sender doesn't own proves nothing, even signed.
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	if f.proveBy(t, "nobody@fountbox.com", signedMail("jane@example.com", "nobody@fountbox.com", "example.com")) {
		t.Fatal("mail to an unknown worker proved")
	}
}

func TestRecordedSignerProves(t *testing.T) {
	f := newOwnerFixture(t)
	const gapps = "example.com.0.gappssmtp.com"
	mail := signedMail("jane@example.com", worker, gapps)
	f.set(t, f.id, 1, "jane@example.com")
	if f.proveBy(t, worker, mail) {
		t.Fatal("an unrecorded signer proved")
	}
	if err := f.s.SetOwners(context.Background(), f.id, 2, []string{"jane@example.com"}, map[string]string{"Jane@Example.com": gapps}, nil); err != nil {
		t.Fatal(err)
	}
	o := f.state(t, "jane@example.com")
	if len(o.Signer) != 32 {
		t.Fatalf("signer %x", o.Signer)
	}
	b, _ := json.Marshal(o)
	if bytes.Contains(b, []byte("gappssmtp")) {
		t.Fatal("the signer is stored in plaintext")
	}
	if f.proveBy(t, worker, signedMail("jane@example.com", worker, "other.0.gappssmtp.com")) {
		t.Fatal("another signer proved")
	}
	if !f.proveBy(t, worker, mail) {
		t.Fatal("the recorded signer didn't prove")
	}
}

// The owner's own domain counts alongside a recorded signer.
func TestOwnDomainProvesWithARecordedSigner(t *testing.T) {
	f := newOwnerFixture(t)
	if err := f.s.SetOwners(context.Background(), f.id, 1, []string{"jane@example.com"}, map[string]string{"jane@example.com": "tenant.onmicrosoft.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if !f.proveBy(t, worker, signedMail("jane@example.com", worker, "example.com")) {
		t.Fatal("aligned mail didn't prove")
	}
}

func TestSignersAreUpdatedAndCleared(t *testing.T) {
	f := newOwnerFixture(t)
	ctx := context.Background()
	f.set(t, f.id, 1, "jane@example.com")
	// A changed signer is written even at the stored version.
	if err := f.s.SetOwners(ctx, f.id, 1, []string{"jane@example.com"}, map[string]string{"jane@example.com": "a.example.net"}, nil); err != nil {
		t.Fatal(err)
	}
	first := f.state(t, "jane@example.com").Signer
	if len(first) == 0 {
		t.Fatal("signer not recorded on a resend")
	}
	if err := f.s.SetOwners(ctx, f.id, 2, []string{"jane@example.com"}, map[string]string{"jane@example.com": "b.example.net"}, nil); err != nil {
		t.Fatal(err)
	}
	if s := f.state(t, "jane@example.com").Signer; len(s) == 0 || bytes.Equal(s, first) {
		t.Fatal("signer not replaced")
	}
	// The owner's own domain, or no entry, is no recorded signer.
	if err := f.s.SetOwners(ctx, f.id, 3, []string{"jane@example.com"}, map[string]string{"jane@example.com": "example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if s := f.state(t, "jane@example.com").Signer; s != nil {
		t.Fatalf("own domain recorded as %x", s)
	}
	if err := f.s.SetOwners(ctx, f.id, 4, []string{"jane@example.com"}, map[string]string{"jane@example.com": "b.example.net"}, nil); err != nil {
		t.Fatal(err)
	}
	recorded := f.state(t, "jane@example.com").Signer
	// A write with no entry, as from a device that can't see the signer, keeps it.
	f.set(t, f.id, 5, "jane@example.com", "bob@example.com")
	if s := f.state(t, "jane@example.com").Signer; !bytes.Equal(s, recorded) {
		t.Fatal("a write with no entry changed the signer")
	}
	if !f.proveBy(t, worker, signedMail("jane@example.com", worker, "b.example.net")) {
		t.Fatal("the kept signer didn't prove")
	}
	// A resend that changes nothing doesn't write, with or without the same signer.
	before := bytes.Clone(f.blobs.objs[routing.ObjectKey])
	f.set(t, f.id, 5, "jane@example.com", "bob@example.com")
	if err := f.s.SetOwners(ctx, f.id, 5, []string{"jane@example.com", "bob@example.com"}, map[string]string{"jane@example.com": "b.example.net"}, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, f.blobs.objs[routing.ObjectKey]) {
		t.Fatal("a resend that changes nothing rewrote routing data")
	}
	// A resend with a different owner list is still stale, signers or not.
	if err := f.s.SetOwners(ctx, f.id, 5, []string{"jane@example.com"}, map[string]string{"jane@example.com": "c.example.net"}, nil); !errors.Is(err, routing.ErrStaleVersion) {
		t.Fatalf("resend with another list: %v", err)
	}
	// Removing an owner drops their signer; adding them back starts with none.
	f.set(t, f.id, 6, "bob@example.com")
	f.set(t, f.id, 7, "jane@example.com", "bob@example.com")
	if s := f.state(t, "jane@example.com").Signer; s != nil {
		t.Fatal("a removed owner's signer came back")
	}
}

func TestBadSignersChangeNothing(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	for name, signers := range map[string]map[string]string{
		"not an owner":      {"bob@example.com": "example.net"},
		"uppercase":         {"jane@example.com": "Example.net"},
		"one label":         {"jane@example.com": "localhost"},
		"an address":        {"jane@example.com": "jane@example.net"},
		"empty":             {"jane@example.com": ""},
		"a leading hyphen":  {"jane@example.com": "-x.example.net"},
		"an empty label":    {"jane@example.com": "x..example.net"},
		"a trailing dot":    {"jane@example.com": "example.net."},
		"the owner twice":   {"jane@example.com": "a.example.net", "JANE@example.com": "b.example.net"},
		"an underscore":     {"jane@example.com": "x_y.example.net"},
		"a non-ASCII label": {"jane@example.com": "exämple.net"},
	} {
		t.Run(name, func(t *testing.T) {
			before, _ := f.s.Snapshot(f.id)
			err := f.s.SetOwners(context.Background(), f.id, 2, []string{"jane@example.com"}, signers, nil)
			if !errors.Is(err, routing.ErrSigner) {
				t.Fatalf("got %v, want ErrSigner", err)
			}
			if after, _ := f.s.Snapshot(f.id); !reflect.DeepEqual(before, after) {
				t.Fatal("a refused write changed the record")
			}
		})
	}
}

// A new owner is sent nothing: no proof mail, only the notices to proved owners.
func TestNewOwnerGetsNoProofMail(t *testing.T) {
	f := newOwnerFixture(t)
	f.set(t, f.id, 1, "jane@example.com")
	f.prove(t, "jane@example.com")
	f.set(t, f.id, 2, "jane@example.com", "bob@example.com")
	ns := pending(t, f.s)
	if len(ns) != 1 || ns[0].Kind != routing.NoticeNewOwner || ns[0].To != "jane@example.com" {
		t.Fatalf("queued %+v", ns)
	}
	if !f.proveBy(t, worker, signedMail("bob@example.com", worker, "example.com")) {
		t.Fatal("bob's mail didn't prove him")
	}
}
