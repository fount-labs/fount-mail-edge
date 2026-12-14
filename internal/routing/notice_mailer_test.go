package routing_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/dkim"
	"github.com/fount-labs/fount-mail-edge/internal/header"
	"github.com/fount-labs/fount-mail-edge/internal/notice"
	"github.com/fount-labs/fount-mail-edge/internal/send"
)

type recordingDeliverer struct {
	status send.Status
	msgs   [][]byte
}

func (d *recordingDeliverer) Deliver(_ context.Context, _ string, rcpts []string, data []byte) []send.Result {
	d.msgs = append(d.msgs, data)
	out := make([]send.Result, len(rcpts))
	for i, r := range rcpts {
		out[i] = send.Result{Recipient: r, Status: d.status}
	}
	return out
}

// The queue and notice.Mailer together: a proved owner hears of a new one, in a
// mail with nothing to reply to, and a dead domain doesn't stay queued.
func TestOwnerNoticesThroughTheMailer(t *testing.T) {
	f := newOwnerFixture(t)
	ctx := context.Background()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	d := &recordingDeliverer{status: send.Sent}
	m, err := notice.New(notice.Options{
		MailDomain: "@fountbox.com",
		Signers:    []*dkim.Signer{{Domain: "fountbox.com", Selector: "f1e", Key: key}},
		Deliverer:  d,
		License:    f.s.LicenseOf,
		Now:        f.clk.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.set(t, f.id, 1, "jane@example.com")
	f.prove(t, "jane@example.com")
	f.set(t, f.id, 2, "jane@example.com", "bob@example.com")
	if r, err := f.s.DrainNotices(ctx, m); err != nil || r.Sent != 1 {
		t.Fatalf("drain: %+v %v", r, err)
	}
	fields, _, err := header.Split(d.msgs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(header.Get(fields, "reply-to")) != 0 {
		t.Fatal("a notice has a Reply-To")
	}

	d.status = send.Permanent
	f.set(t, f.id, 3, "jane@example.com", "bob@example.com", "carol@example.com")
	if r, err := f.s.DrainNotices(ctx, m); err != nil || r.Dropped != 1 {
		t.Fatalf("drain to a dead domain: %+v %v", r, err)
	}
	if ns := pending(t, f.s); len(ns) != 0 {
		t.Fatalf("undeliverable notices still queued: %+v", ns)
	}
}
