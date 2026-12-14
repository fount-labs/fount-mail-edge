package routing_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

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
	if err := f.s.SetOwners(context.Background(), wid, 2, []string{"jane@example.com"}, map[string]string{"jane@example.com": gapps}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.s.AdmitSender(context.Background(), agent, signedMail("jane@example.com", agent, gapps)); err != nil {
		t.Fatalf("recorded signer: %v", err)
	}
}

// Microsoft 365 doesn't sign To: a signed Message-ID and a Date within 6 hours
// stand in for it.
func TestAgentAdmitsUnsignedToWithinSixHours(t *testing.T) {
	ms := func(age time.Duration, mid string) []byte {
		return check(func(v *sendercheck.Verdict) {
			v.From = sendercheck.From{Address: "jane@example.com", Domain: "example.com"}
			v.Headers.To, v.Headers.MessageID = []string{agent}, mid
			s := int64(-age.Seconds())
			v.DateSkewSeconds = &s
			v.DKIM[0].Domain = "example.com"
			v.DKIM[0].Headers = []string{"from", "date", "subject", "message-id"}
			v.DKIM[0].Covers, v.DKIM[0].Unsigned = false, []string{"to"}
		})
	}
	f, _ := agentFixture(t)
	if err := f.s.AdmitSender(context.Background(), agent, ms(5*time.Hour, "<a@example.com>")); err != nil {
		t.Fatalf("within 6h: %v", err)
	}
	for name, c := range map[string][]byte{"7h old": ms(7*time.Hour, "<a@example.com>"), "no Message-ID": ms(time.Hour, "")} {
		if err := f.s.AdmitSender(context.Background(), agent, c); !errors.Is(err, store.ErrSenderRefused) {
			t.Errorf("%s: %v", name, err)
		}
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
	// Each case below changes one thing about mail the gate takes.
	if f, _ := agentFixture(t); f.s.AdmitSender(context.Background(), agent, jane(func(*sendercheck.Verdict) {})) != nil {
		t.Fatal("the unchanged message is refused")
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
		"no single From":      jane(func(v *sendercheck.Verdict) { v.From = sendercheck.From{Error: "2 From fields"} }),
		"a body length (l=)":  jane(func(v *sendercheck.Verdict) { v.DKIM[0].BodyLength = true }),
		"a testing key (t=y)": jane(func(v *sendercheck.Verdict) { v.DKIM[0].Testing = true }),
		"a weak RSA key": jane(func(v *sendercheck.Verdict) {
			v.DKIM[0].Algorithm, v.DKIM[0].KeyBits = "rsa-sha256", 512
		}),
		"rsa-sha1": jane(func(v *sendercheck.Verdict) {
			v.DKIM[0].Algorithm, v.DKIM[0].KeyBits = "rsa-sha1", 2048
		}),
		"From not covered": jane(func(v *sendercheck.Verdict) {
			v.DKIM[0].Covers, v.DKIM[0].Identity, v.DKIM[0].Unsigned = false, false, []string{"from"}
		}),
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

// A handle record under the coordinator runs jobs (an agent from before the base
// address was hidden), so it's gated like any agent.
func TestCoordinatedHandleIsGated(t *testing.T) {
	ctx := context.Background()
	f, _ := agentFixture(t)
	if err := f.s.EnrollCoordinator(ctx, f.id, certFor(t, 1, edKey(t).Public().(ed25519.PublicKey))); err != nil {
		t.Fatal(err)
	}
	f.set(t, f.id, 1, "jane@example.com")
	const handle = "smith@fountbox.com"
	if err := f.s.AdmitSender(ctx, handle, signedMail("mallory@example.org", handle, "example.org")); !errors.Is(err, store.ErrSenderRefused) {
		t.Fatalf("stranger to a coordinated handle: got %v, want ErrSenderRefused", err)
	}
	if err := f.s.AdmitSender(ctx, handle, signedMail("jane@example.com", handle, "example.com")); err != nil {
		t.Fatalf("owner to a coordinated handle: %v", err)
	}
}

// A reply to mail the agent sent gets no exemption: In-Reply-To and References
// carry no proof of who sent it, so an unsigned reply with a forged From is
// refused, and an owner's signed reply to a paused agent is refused as paused.
func TestAgentReplyIsNotExempt(t *testing.T) {
	ctx := context.Background()
	f, wid := agentFixture(t)
	const id = "<c.1765000000.abcdefghijklmnopqrstuvwxyz@fountbox.com>"
	for _, from := range []string{"bob@example.net", "jane@example.com"} {
		unsigned := check(func(v *sendercheck.Verdict) {
			v.From = sendercheck.From{Address: from, Domain: domainOf(from)}
			v.Headers.To = []string{agent}
			v.Headers.InReplyTo = id
			v.Headers.References = id
			v.DKIM = []sendercheck.Signature{}
		})
		if err := f.s.AdmitSender(ctx, agent, unsigned); !errors.Is(err, store.ErrSenderRefused) {
			t.Fatalf("unsigned reply from %s: got %v, want ErrSenderRefused", from, err)
		}
	}
	if err := f.s.SetPaused(ctx, wid, true); err != nil {
		t.Fatal(err)
	}
	signed := check(func(v *sendercheck.Verdict) {
		v.From = sendercheck.From{Address: "jane@example.com", Domain: "example.com"}
		v.Headers.To = []string{agent}
		v.Headers.InReplyTo = id
		v.DKIM[0].Domain = "example.com"
		v.DKIM[0].Aligned = true
	})
	if err := f.s.AdmitSender(ctx, agent, signed); !errors.Is(err, store.ErrAgentPaused) {
		t.Fatalf("owner's reply to a paused agent: got %v, want ErrAgentPaused", err)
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

// During a deploy two instances run. Only an instance's own lost write marks its
// copy stale, so a refusal reloads first: the other instance's new owner, or its
// resume, holds here too. (A stale admit needs no reload: storing it spends a
// sequence, which conflicts and reloads.) Within a second of the last load it decides on the copy
// in hand, so a run of refusals reloads at most once a second.
func TestRefusalReloadsAStaleCopy(t *testing.T) {
	ctx := context.Background()
	f, wid := agentFixture(t)
	other := f.reload(t)
	bob := signedMail("bob@example.net", agent, "example.net")
	jane := signedMail("jane@example.com", agent, "example.com")

	f.set(t, wid, 2, "jane@example.com", "bob@example.net")
	if err := other.AdmitSender(ctx, agent, bob); !errors.Is(err, store.ErrSenderRefused) {
		t.Fatalf("within a second of loading: got %v, want the copy in hand's refusal", err)
	}
	f.clk.t = f.clk.t.Add(2 * time.Second)
	if err := other.AdmitSender(ctx, agent, bob); err != nil {
		t.Fatalf("new owner on the other instance: %v", err)
	}

	if err := f.s.SetPaused(ctx, wid, true); err != nil {
		t.Fatal(err)
	}
	paused := f.reload(t)
	if err := f.s.SetPaused(ctx, wid, false); err != nil {
		t.Fatal(err)
	}
	f.clk.t = f.clk.t.Add(2 * time.Second)
	if err := paused.AdmitSender(ctx, agent, jane); err != nil {
		t.Fatalf("resumed on the other instance: %v", err)
	}
}

// downBlobs fails GetVersioned while fail is set, and counts the calls.
type downBlobs struct {
	*memBlobs
	fail bool
	gets int
}

func (b *downBlobs) GetVersioned(ctx context.Context, k string) ([]byte, string, error) {
	b.gets++
	if b.fail {
		return nil, "", errors.New("s3 down")
	}
	return b.memBlobs.GetVersioned(ctx, k)
}

// A reload that fails answers from the copy in hand, and the next refusal within
// a second doesn't try again, so an outage costs one GET a second under the lock,
// not one per stranger.
func TestFailedRefusalReloadIsRateLimited(t *testing.T) {
	ctx := context.Background()
	f, wid := agentFixture(t)
	fb := &downBlobs{memBlobs: f.blobs}
	other := newStore(t, fb, f.rk, f.mk, routing.WithClock(f.clk.now))
	bob := signedMail("bob@example.net", agent, "example.net")
	f.set(t, wid, 2, "jane@example.com", "bob@example.net")

	f.clk.t = f.clk.t.Add(2 * time.Second)
	fb.fail, fb.gets = true, 0
	for range 3 {
		if err := other.AdmitSender(ctx, agent, bob); !errors.Is(err, store.ErrSenderRefused) {
			t.Fatalf("reload failing: got %v, want the copy in hand's refusal", err)
		}
	}
	if fb.gets != 1 {
		t.Fatalf("%d reloads in one second, want 1", fb.gets)
	}
	f.clk.t = f.clk.t.Add(2 * time.Second)
	if err := other.AdmitSender(ctx, agent, bob); !errors.Is(err, store.ErrSenderRefused) || fb.gets != 2 {
		t.Fatalf("a second later: %v after %d reloads, want a refusal after 2", err, fb.gets)
	}
	fb.fail = false
	f.clk.t = f.clk.t.Add(2 * time.Second)
	if err := other.AdmitSender(ctx, agent, bob); err != nil {
		t.Fatalf("S3 back: %v", err)
	}
}
