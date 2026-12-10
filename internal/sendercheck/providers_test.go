package sendercheck

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/dkim"
	"github.com/fount-labs/fount-mail-edge/internal/header"
)

// provider signs a message with the h= list a real provider uses, so each case
// is the shape of mail Gmail, Microsoft 365, Proton or Yahoo sends.
type provider struct {
	key ed25519.PrivateKey
	txt string
}

func newProvider(t *testing.T) provider {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dkim.TXTRecord(k)
	if err != nil {
		t.Fatal(err)
	}
	return provider{key: k, txt: rec}
}

// sign returns msg with a passing example.com signature over h, and with an l=
// tag when bodyLength.
func (p provider) sign(t *testing.T, msg string, h []string, bodyLength bool) string {
	t.Helper()
	fields, body, err := header.Split([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	canon := dkim.RelaxedBody(body)
	bh := sha256.Sum256(canon)
	l := ""
	if bodyLength {
		l = fmt.Sprintf(" l=%d;", len(canon))
	}
	tags := fmt.Sprintf("v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=s1;%s\r\n h=%s;\r\n bh=%s;\r\n b=",
		l, strings.Join(h, ":"), base64.StdEncoding.EncodeToString(bh[:]))
	unsigned := "DKIM-Signature: " + tags
	sig := ed25519.Sign(p.key, dkim.HeaderHash(fields, h, unsigned))
	return unsigned + base64.StdEncoding.EncodeToString(sig) + "\r\n" + msg
}

func (p provider) check(t *testing.T, raw string, receivedAt time.Time) *Verdict {
	t.Helper()
	v, err := Check(Input{Raw: []byte(raw), Recipient: recipient, ReceivedAt: receivedAt}, func(name string) ([]string, error) {
		if name == "s1._domainkey.example.com" {
			return []string{p.txt}, nil
		}
		return nil, errNoRecord
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.DKIM) != 1 {
		t.Fatalf("%d signatures", len(v.DKIM))
	}
	return v
}

var sent = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// message is a header with fields in order, then a body.
func message(fields ...string) string {
	return strings.Join(fields, "\r\n") + "\r\n\r\nQ3 numbers attached.\r\n"
}

var (
	fromF = "From: Owner <owner@example.com>"
	toF   = "To: " + recipient
	dateF = "Date: " + sent.Format(time.RFC1123Z)
	subjF = "Subject: Q3 numbers"
	midF  = "Message-ID: <a1@example.com>"
	mimeF = "MIME-Version: 1.0"
	ctF   = "Content-Type: text/plain; charset=utf-8"
)

func h(s string) []string { return strings.Split(s, ":") }

func TestGmailIsSignedOnTheTwoDayWindow(t *testing.T) {
	p := newProvider(t)
	raw := p.sign(t, message(fromF, toF, dateF, subjF, midF, mimeF, ctF),
		h("to:subject:message-id:date:from:mime-version:content-type"), false)
	v := p.check(t, raw, sent.Add(47*time.Hour))
	s := v.DKIM[0]
	if !s.Covers || !s.Identity || len(s.Unsigned) != 0 || !v.Aligned || !v.RecipientSigned {
		t.Fatalf("%+v", s)
	}
	if !v.SignedBy("example.com", recipient) {
		t.Fatal("Gmail refused at 47h")
	}
	if p.check(t, raw, sent.Add(MaxDateAge+time.Minute)).SignedBy("example.com", recipient) {
		t.Fatal("Gmail accepted past 2 days")
	}
}

func TestMicrosoft365LeavesToUnsigned(t *testing.T) {
	p := newProvider(t)
	const ms = "From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck"
	ad := "X-MS-Exchange-SenderADCheck: 1"
	raw := p.sign(t, message(fromF, toF, dateF, subjF, midF, ctF, mimeF, ad), h(ms), false)
	v := p.check(t, raw, sent.Add(5*time.Hour))
	s := v.DKIM[0]
	if s.Covers || !s.Identity || !slices.Equal(s.Unsigned, []string{"to"}) || v.RecipientSigned {
		t.Fatalf("%+v", s)
	}
	if !v.SignedBy("example.com", recipient) {
		t.Fatal("refused within 6h")
	}
	if p.check(t, raw, sent.Add(7*time.Hour)).SignedBy("example.com", recipient) {
		t.Fatal("accepted at 7h")
	}
	// Message-ID present but unsigned.
	noMID := p.sign(t, message(fromF, toF, dateF, subjF, midF, ctF, mimeF, ad),
		h("From:Date:Subject:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck"), false)
	if v := p.check(t, noMID, sent.Add(time.Hour)); v.SignedBy("example.com", recipient) || !slices.Contains(v.DKIM[0].Unsigned, "message-id") {
		t.Fatalf("unsigned Message-ID accepted: %+v", v.DKIM[0])
	}
	// No Message-ID at all.
	absent := p.sign(t, message(fromF, toF, dateF, subjF, ctF, mimeF, ad), h(ms), false)
	if p.check(t, absent, sent.Add(time.Hour)).SignedBy("example.com", recipient) {
		t.Fatal("no Message-ID accepted")
	}
	// The agent only in Bcc.
	bcc := p.sign(t, message(fromF, "To: bob@example.com", dateF, subjF, midF, ctF, mimeF, ad), h(ms), false)
	if p.check(t, bcc, sent.Add(time.Hour)).SignedBy("example.com", recipient) {
		t.Fatal("Bcc accepted")
	}
	// In an unsigned Cc, it's the same 6-hour rule.
	cc := p.sign(t, message(fromF, "To: bob@example.com", "Cc: "+recipient, dateF, subjF, midF, ctF, mimeF, ad), h(ms), false)
	if !p.check(t, cc, sent.Add(time.Hour)).SignedBy("example.com", recipient) || p.check(t, cc, sent.Add(7*time.Hour)).SignedBy("example.com", recipient) {
		t.Fatal("unsigned Cc doesn't take the 6-hour rule")
	}
}

func TestProtonLeavesThreadingAndMIMEUnsigned(t *testing.T) {
	p := newProvider(t)
	raw := p.sign(t, message(dateF, toF, fromF, subjF, midF, "Feedback-ID: abc:proton", mimeF, ctF,
		"In-Reply-To: <x@fountbox.com>", "References: <x@fountbox.com>"),
		h("Date:To:From:Subject:Message-ID:Feedback-ID:From:To:Cc:Date:Subject:Reply-To:Feedback-ID:Message-ID:BIMI-Selector"), false)
	v := p.check(t, raw, sent.Add(47*time.Hour))
	s := v.DKIM[0]
	if s.Covers || !s.Identity || !slices.Equal(s.Unsigned, []string{"in-reply-to", "references", "content-type", "mime-version"}) {
		t.Fatalf("%+v", s)
	}
	if !v.SignedBy("example.com", recipient) {
		t.Fatal("Proton refused at 47h")
	}
}

func TestYahooLeavesMIMEUnsigned(t *testing.T) {
	p := newProvider(t)
	raw := p.sign(t, message(fromF, toF, dateF, subjF, midF, mimeF, ctF), h("Date:From:To:Subject:Message-ID"), false)
	v := p.check(t, raw, sent.Add(time.Hour))
	s := v.DKIM[0]
	if s.Covers || !s.Identity || !slices.Equal(s.Unsigned, []string{"content-type", "mime-version"}) || !v.SignedBy("example.com", recipient) {
		t.Fatalf("%+v", s)
	}
}

func TestIdentityMustBeFullySigned(t *testing.T) {
	p := newProvider(t)
	all := "from:to:date:subject:message-id:mime-version:content-type"
	for name, raw := range map[string]string{
		"Subject unsigned": p.sign(t, message(fromF, toF, dateF, subjF, midF, mimeF, ctF), h("from:to:date:message-id:mime-version:content-type"), false),
		"From duplicated, one copy unsigned": "From: Mallory <owner@example.com>\r\n" +
			p.sign(t, message(fromF, toF, dateF, subjF, midF, mimeF, ctF), h(all), false),
	} {
		v := p.check(t, raw, sent.Add(time.Hour))
		if s := v.DKIM[0]; s.Result != "pass" || s.Covers || s.Identity || v.SignedBy("example.com", recipient) {
			t.Errorf("%s: %+v", name, s)
		}
	}
	v := p.check(t, p.sign(t, message(fromF, toF, dateF, subjF, midF, mimeF, ctF), h(all), true), sent.Add(time.Hour))
	if s := v.DKIM[0]; !s.BodyLength || !s.Covers || s.Identity || v.SignedBy("example.com", recipient) {
		t.Errorf("l=: %+v", s)
	}
}
