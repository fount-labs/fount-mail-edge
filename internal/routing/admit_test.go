package routing_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/routing"
	"github.com/fount-labs/fount-mail-edge/internal/sendercheck"
	"github.com/fount-labs/fount-mail-edge/internal/store"
)

const agent = "ap.smith@fountbox.com"

// agentFixture is a handle, smith@, with one email agent, ap.smith@, owned by jane.
func agentFixture(t *testing.T) (*ownerFixture, []byte) {
	t.Helper()
	f := newOwnerFixture(t)
	child := newKeyset(t)
	wid, err := f.s.AddAddress(context.Background(), routing.NewAddress{
		ParentMailboxID: f.id, Handle: "smith@fountbox.com", Address: agent,
		DecryptionKey: child.dec.PublicKey().Bytes(), SigningKey: child.sign.Public().(ed25519.PublicKey),
		OwnerChangeKey: child.ownerChange.Public().(ed25519.PublicKey), PasskeyKey: child.passkey.Public().(ed25519.PublicKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.set(t, wid, 1, "jane@example.com")
	return f, wid
}

func TestAgentAdmitsItsOwnersSignedMail(t *testing.T) {
	f, _ := agentFixture(t)
	ctx := context.Background()
	if err := f.s.AdmitSender(ctx, agent, signedMail("Jane@example.com", agent, "example.com")); err != nil {
		t.Fatalf("owner's signed mail: %v", err)
	}
	// A reply to the agent's tagged address, signed with the tag in To.
	if err := f.s.AdmitSender(ctx, "ap.smith+t1@fountbox.com", signedMail("jane@example.com", "ap.smith+t1@fountbox.com", "example.com")); err != nil {
		t.Fatalf("owner's signed reply: %v", err)
	}
}

func TestAgentAdmitsARecordedSigner(t *testing.T) {
	f, wid := agentFixture(t)
	const gapps = "example.com.0.gappssmtp.com"
	if err := f.s.SetOwners(context.Background(), wid, 2, []string{"jane@example.com"}, map[string]string{"jane@example.com": gapps}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AdmitSender(context.Background(), agent, signedMail("jane@example.com", agent, gapps)); err != nil {
		t.Fatalf("recorded signer: %v", err)
	}
}

func TestAgentRefusesEveryoneElse(t *testing.T) {
	jane := func(change func(*sendercheck.Verdict)) []byte {
		return check(func(v *sendercheck.Verdict) {
			v.From = sendercheck.From{Address: "jane@example.com", Domain: "example.com"}
			v.Headers.To = []string{agent}
			v.DKIM[0].Domain = "example.com"
			change(v)
		})
	}
	for name, c := range map[string][]byte{
		"a stranger, signed":                signedMail("mallory@example.org", agent, "example.org"),
		"an owner's From, unsigned (spoof)": jane(func(v *sendercheck.Verdict) { v.DKIM = []sendercheck.Signature{} }),
		"an owner's From, another signer":   signedMail("jane@example.com", agent, "example.org"),
		"an owner's From, failed signature": jane(func(v *sendercheck.Verdict) { v.DKIM[0].Result = "fail" }),
		"the agent only in Bcc":             jane(func(v *sendercheck.Verdict) { v.Headers.To = []string{"bob@example.com"} }),
		"a replayed date": jane(func(v *sendercheck.Verdict) {
			s := int64(-sendercheck.MaxDateAge.Seconds() - 1)
			v.DateSkewSeconds = &s
		}),
		"no single From":        jane(func(v *sendercheck.Verdict) { v.From = sendercheck.From{Error: "2 From fields"} }),
		"an unreadable message": sendercheck.Failed("the message header couldn't be read"),
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := agentFixture(t)
			if err := f.s.AdmitSender(context.Background(), agent, c); !errors.Is(err, store.ErrSenderRefused) {
				t.Fatalf("got %v, want ErrSenderRefused", err)
			}
		})
	}
}

// An agent with no owners takes nothing.
func TestAgentWithNoOwnersRefuses(t *testing.T) {
	f, wid := agentFixture(t)
	f.set(t, wid, 2)
	if err := f.s.AdmitSender(context.Background(), agent, signedMail("jane@example.com", agent, "example.com")); !errors.Is(err, store.ErrSenderRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestAgentCheckErrorsAreTemporary(t *testing.T) {
	for name, c := range map[string][]byte{
		"a check that couldn't run": sendercheck.Failed("the edge couldn't check the sender"),
		"not a check":               []byte("nope"),
		"DNS failed for the owner's signer": check(func(v *sendercheck.Verdict) {
			v.From = sendercheck.From{Address: "jane@example.com", Domain: "example.com"}
			v.Headers.To = []string{agent}
			v.DKIM[0].Domain, v.DKIM[0].Result = "example.com", "temperror"
		}),
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := agentFixture(t)
			if err := f.s.AdmitSender(context.Background(), agent, c); !errors.Is(err, store.ErrSenderUnchecked) {
				t.Fatalf("got %v, want ErrSenderUnchecked", err)
			}
		})
	}
	// A stranger is refused even when DNS fails: they'd never be admitted.
	f, _ := agentFixture(t)
	c := check(func(v *sendercheck.Verdict) {
		v.From = sendercheck.From{Address: "mallory@example.org", Domain: "example.org"}
		v.Headers.To = []string{agent}
		v.DKIM[0].Domain, v.DKIM[0].Result = "example.org", "temperror"
	})
	if err := f.s.AdmitSender(context.Background(), agent, c); !errors.Is(err, store.ErrSenderRefused) {
		t.Fatalf("stranger with a DNS failure: %v", err)
	}
}

// The base address isn't an agent and keeps today's behaviour, and the gate has
// no view on addresses nobody holds or on proof replies.
func TestNonAgentsAreNotGated(t *testing.T) {
	f, _ := agentFixture(t)
	stranger := signedMail("mallory@example.org", "smith@fountbox.com", "example.org")
	for _, rcpt := range []string{"smith@fountbox.com", "smith+t@fountbox.com", "nobody@fountbox.com", "fount+abc@fountbox.com"} {
		if err := f.s.AdmitSender(context.Background(), rcpt, stranger); err != nil {
			t.Fatalf("%s: %v", rcpt, err)
		}
	}
}

// A reply to a connect mail gets no exemption: In-Reply-To and References carry
// no proof, so an unsigned reply with a forged From is refused, and an owner's
// signed reply to a paused agent is refused as paused.
func TestAgentConnectReplyIsNotExempt(t *testing.T) {
	ctx := context.Background()
	f, wid := agentFixture(t)
	issued := f.clk.t.Unix()
	for _, from := range []string{"bob@example.net", "jane@example.com"} {
		id := routing.ConnectID(issued, f.s.ConnectMAC(wid, from, issued), "@fountbox.com")
		unsigned := check(func(v *sendercheck.Verdict) {
			v.From = sendercheck.From{Address: from, Domain: domainOf(from)}
			v.Headers.To = []string{agent}
			v.Headers.InReplyTo = id
			v.Headers.References = id
			v.DKIM = []sendercheck.Signature{}
		})
		if err := f.s.AdmitSender(ctx, agent, unsigned); !errors.Is(err, store.ErrSenderRefused) {
			t.Fatalf("unsigned connect reply from %s: got %v, want ErrSenderRefused", from, err)
		}
	}
	if err := f.s.SetPaused(ctx, wid, true); err != nil {
		t.Fatal(err)
	}
	id := routing.ConnectID(issued, f.s.ConnectMAC(wid, "jane@example.com", issued), "@fountbox.com")
	signed := check(func(v *sendercheck.Verdict) {
		v.From = sendercheck.From{Address: "jane@example.com", Domain: "example.com"}
		v.Headers.To = []string{agent}
		v.Headers.InReplyTo = id
		v.DKIM[0].Domain = "example.com"
		v.DKIM[0].Aligned = true
	})
	if err := f.s.AdmitSender(ctx, agent, signed); !errors.Is(err, store.ErrAgentPaused) {
		t.Fatalf("owner's connect reply to a paused agent: got %v, want ErrAgentPaused", err)
	}
}

// A paused agent refuses its owners' mail as paused, so their server tells them,
// and a stranger still learns only that it takes mail from its owners. A lapsed
// agent isn't paused here: its mail is held until the account is paid.
func TestPausedAgentRefusesItsOwners(t *testing.T) {
	ctx := context.Background()
	f, wid := agentFixture(t)
	owner := signedMail("jane@example.com", agent, "example.com")
	stranger := signedMail("mallory@example.org", agent, "example.org")

	if err := f.s.SetLapsed(ctx, wid, true); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AdmitSender(ctx, agent, owner); err != nil {
		t.Fatalf("lapsed, owner: %v", err)
	}
	if err := f.s.SetPaused(ctx, wid, true); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AdmitSender(ctx, agent, owner); !errors.Is(err, store.ErrAgentPaused) {
		t.Fatalf("paused, owner: got %v, want ErrAgentPaused", err)
	}
	if err := f.s.AdmitSender(ctx, agent, stranger); !errors.Is(err, store.ErrSenderRefused) {
		t.Fatalf("paused, stranger: got %v, want ErrSenderRefused", err)
	}
	if err := f.s.SetPaused(ctx, wid, false); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AdmitSender(ctx, agent, owner); err != nil {
		t.Fatalf("resumed, owner: %v", err)
	}
}
