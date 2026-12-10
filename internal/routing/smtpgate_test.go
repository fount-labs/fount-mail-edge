package routing_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	netsmtp "net/smtp"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/sendercheck"
	"github.com/fount-labs/fount-mail-edge/internal/smtp"
	"github.com/fount-labs/fount-mail-edge/internal/store"
)

type staticCert struct{ c tls.Certificate }

func (s staticCert) Current() (*tls.Certificate, bool) { return &s.c, true }

func selfSigned(t *testing.T, host string) staticCert {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{host}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return staticCert{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}}
}

// headerCheck stands in for DKIM verification only: a message's sender check
// names its From and, for a "DKIM-Signature: d=<domain>" line, one strong,
// covering signature from that domain. Everything after it is the real gate.
func headerCheck(_ context.Context, raw []byte, _ string, _ time.Time) []byte {
	var from, signer string
	for line := range strings.SplitSeq(string(raw), "\r\n") {
		if v, ok := strings.CutPrefix(line, "From: "); ok {
			from = v
		}
		if v, ok := strings.CutPrefix(line, "DKIM-Signature: d="); ok {
			signer = v
		}
	}
	return check(func(v *sendercheck.Verdict) {
		v.From = sendercheck.From{Address: from, Domain: domainOf(from)}
		v.Headers.To = []string{agent}
		if signer == "" {
			v.DKIM = []sendercheck.Signature{}
			return
		}
		v.DKIM[0].Domain = signer
		v.DKIM[0].Aligned = signer == domainOf(from)
	})
}

// SMTP through the real store and routing.AdmitSender: an owner's signed mail is
// stored, and a stranger, an owner's unsigned mail, or any mail to a paused agent
// is refused with the 550 that names no address, and stores nothing.
func TestSMTPGoesThroughTheRealGate(t *testing.T) {
	const host = "mx1.fountbox.com"
	f, wid := agentFixture(t)
	st := store.New(f.s, f.blobs, edKey(t), make([]byte, 16),
		store.WithSenderCheck(headerCheck), store.WithSenderGate(f.s.AdmitSender))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := smtp.New(smtp.Options{Hostname: host, Domain: "@fountbox.com", Certs: selfSigned(t, host),
		Store: st, Recipients: f.s, MaxBytes: 1 << 20, Idle: 5 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()

	deliver := func(from, extra string) (int, string) {
		t.Helper()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("PROXY TCP4 198.51.100.7 203.0.113.1 40000 25\r\n")); err != nil {
			t.Fatal(err)
		}
		c, err := netsmtp.NewClient(conn, host)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.Hello("sender.example"); err != nil {
			t.Fatal(err)
		}
		if err := c.StartTLS(&tls.Config{ServerName: host, InsecureSkipVerify: true}); err != nil {
			t.Fatal(err)
		}
		if err := c.Mail("bounce@sender.example"); err != nil {
			t.Fatal(err)
		}
		if err := c.Rcpt(agent); err != nil {
			t.Fatal(err)
		}
		w, err := c.Data()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(extra + "From: " + from + "\r\nTo: " + agent + "\r\nSubject: hi\r\n\r\nbody\r\n"))
		err = w.Close()
		var te *textproto.Error
		if errors.As(err, &te) {
			return te.Code, te.Msg
		}
		if err != nil {
			t.Fatal(err)
		}
		return 250, ""
	}
	stored := func() int {
		f.blobs.mu.Lock()
		defer f.blobs.mu.Unlock()
		n := 0
		for k := range f.blobs.objs {
			if strings.HasPrefix(k, "edge/mail/") {
				n++
			}
		}
		return n
	}

	for _, tc := range []struct {
		name, from, extra string
		pause             bool
		code              int
		msg               string
	}{
		{"owner, signed", "jane@example.com", "DKIM-Signature: d=example.com\r\n", false, 250, ""},
		{"stranger, signed", "mallory@example.org", "DKIM-Signature: d=example.org\r\n", false, 550, "This address only takes mail from people its owner added"},
		{"owner's From, unsigned", "jane@example.com", "", false, 550, "This address only takes mail from people its owner added"},
		{"owner's From, a stranger's signature", "jane@example.com", "DKIM-Signature: d=example.org\r\n", false, 550, "This address only takes mail from people its owner added"},
		{"owner, paused", "jane@example.com", "DKIM-Signature: d=example.com\r\n", true, 550, "This agent is paused."},
		{"stranger, paused", "mallory@example.org", "DKIM-Signature: d=example.org\r\n", true, 550, "This address only takes mail from people its owner added"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := f.s.SetPaused(context.Background(), wid, tc.pause); err != nil {
				t.Fatal(err)
			}
			before := stored()
			code, msg := deliver(tc.from, tc.extra)
			if code != tc.code || !strings.Contains(msg, tc.msg) {
				t.Fatalf("got %d %q, want %d %q", code, msg, tc.code, tc.msg)
			}
			if strings.Contains(msg, "@") {
				t.Fatalf("the reply names an address: %q", msg)
			}
			if got := stored() - before; got != map[bool]int{true: 1, false: 0}[tc.code == 250] {
				t.Fatalf("%d messages stored for a %d", got, code)
			}
		})
	}
}

// The gate and the sequence are one decision: a pause or an owner removed after
// the gate admits a message, before its sequence is spent, refuses it there,
// with nothing stored and no sequence spent.
func TestGateIsDecidedAgainAtTheSequence(t *testing.T) {
	ctx := context.Background()
	raw := []byte("DKIM-Signature: d=example.com\r\nFrom: jane@example.com\r\nTo: " + agent + "\r\nSubject: hi\r\n\r\nbody\r\n")
	for _, tc := range []struct {
		name   string
		change func(f *ownerFixture, wid []byte) error
		want   error
	}{
		{"paused in between", func(f *ownerFixture, wid []byte) error { return f.s.SetPaused(ctx, wid, true) }, store.ErrAgentPaused},
		{"owner removed in between", func(f *ownerFixture, wid []byte) error {
			return f.s.SetOwners(ctx, wid, 2, []string{"bob@example.net"}, nil, nil)
		}, store.ErrSenderRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, wid := agentFixture(t)
			gate := func(ctx context.Context, rcpt string, check []byte) error {
				err := f.s.AdmitSender(ctx, rcpt, check)
				if err == nil {
					if cerr := tc.change(f, wid); cerr != nil {
						t.Fatal(cerr)
					}
				}
				return err
			}
			st := store.New(f.s, f.blobs, edKey(t), make([]byte, 16),
				store.WithSenderCheck(headerCheck), store.WithSenderGate(gate))
			before, _ := f.s.Snapshot(wid)
			if _, err := st.Put(ctx, store.Envelope{Recipient: agent, Sender: "jane@example.com"}, raw); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if after, _ := f.s.Snapshot(wid); after.Sequence != before.Sequence {
				t.Fatalf("sequence %d -> %d for a refused message", before.Sequence, after.Sequence)
			}
		})
	}
	f, _ := agentFixture(t)
	st := store.New(f.s, f.blobs, edKey(t), make([]byte, 16),
		store.WithSenderCheck(headerCheck), store.WithSenderGate(f.s.AdmitSender))
	if _, err := st.Put(ctx, store.Envelope{Recipient: agent, Sender: "jane@example.com"}, raw); err != nil {
		t.Fatalf("nothing in between: %v", err)
	}
}
