package send

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fount-labs/fount-mail-edge/internal/header"
)

// forbidden are fields the device may not write. The edge adds DKIM itself, and
// the rest either name a party the edge doesn't check (Bcc, Sender) or claim a
// route the message didn't take.
var forbidden = []string{
	"bcc", "sender", "return-path", "received", "dkim-signature",
	"arc-seal", "arc-message-signature", "arc-authentication-results",
	"authentication-results", "resent-from", "resent-sender", "resent-to",
	"resent-cc", "resent-bcc", "resent-date", "resent-message-id",
}

// singletons may appear at most once. Two copies would let the signer and a
// reader each pick a different one.
var singletons = []string{
	"from", "to", "cc", "subject", "date", "message-id", "reply-to",
	"in-reply-to", "references", "mime-version", "content-type",
	"content-transfer-encoding", "auto-submitted",
}

var required = []string{"from", "to", "subject", "date", "message-id"}

// Message is a checked outbound message.
type Message struct {
	Raw        []byte   // exactly what the device sent; the edge only prepends DKIM
	From       string   // the worker's address, lowercased
	Recipients []string // To and Cc, lowercased, without repeats
	MessageID  string   // the Message-ID field's value as written, which keys Dedupe
	// Kind is "" for a send to owners and KindInvite for a team invite. It's
	// set by the path that checked the message, not read from it.
	Kind string
}

// Parse checks the message shape the edge will sign and send. It doesn't decide
// who may receive it; Policy does that.
func Parse(raw []byte) (*Message, error) {
	fields, body, err := header.Split(raw)
	if err != nil {
		return nil, err
	}
	for _, c := range body {
		if c >= 0x80 {
			return nil, errors.New("8-bit body: encode it as quoted-printable or base64")
		}
	}
	for _, f := range fields {
		name := strings.ToLower(f.Name)
		if strings.HasPrefix(name, "resent-") || slices.Contains(forbidden, name) {
			return nil, fmt.Errorf("the device may not set %s", f.Name)
		}
	}
	for _, n := range singletons {
		if len(header.Get(fields, n)) > 1 {
			return nil, fmt.Errorf("more than one %s", n)
		}
	}
	for _, n := range required {
		if len(header.Get(fields, n)) == 0 {
			return nil, fmt.Errorf("no %s", n)
		}
	}

	from, err := parseMailboxList(header.Get(fields, "from")[0].Value())
	if err != nil || len(from) != 1 {
		return nil, errors.New("the From field must hold exactly one plain address")
	}
	m := &Message{Raw: raw, From: from[0], MessageID: header.Get(fields, "message-id")[0].Value()}
	if m.MessageID == "" {
		return nil, errors.New("empty Message-ID")
	}

	if rt := header.Get(fields, "reply-to"); len(rt) == 1 {
		addrs, err := parseMailboxList(rt[0].Value())
		if err != nil || len(addrs) != 1 || withoutTag(addrs[0]) != m.From {
			return nil, errors.New("the Reply-To field must be the worker's own address")
		}
	}

	seen := map[string]bool{}
	for _, n := range []string{"to", "cc"} {
		for _, f := range header.Get(fields, n) {
			addrs, err := parseMailboxList(f.Value())
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			for _, a := range addrs {
				if !seen[a] {
					seen[a] = true
					m.Recipients = append(m.Recipients, a)
				}
			}
		}
	}
	if len(m.Recipients) == 0 {
		return nil, errors.New("no recipients")
	}
	if as := header.Get(fields, "auto-submitted"); len(as) == 1 && autoSubmittedValue(as[0].Value()) == "no" {
		return nil, errors.New("Auto-Submitted can't be no: every message the edge sends is automatic")
	}
	return m, nil
}

// autoSubmitted is the field the edge adds to every message it sends that
// doesn't carry one (RFC 3834 §5): an agent's reply is automatic mail, so an
// auto-responder on the other side doesn't answer it and start a loop (design
// §14, §15).
const autoSubmitted = "Auto-Submitted: auto-generated\r\n"

// autoSubmittedValue is a field value's keyword, lowercased, without its
// parameters or comments.
func autoSubmittedValue(v string) string {
	v, _, _ = strings.Cut(v, ";")
	v, _, _ = strings.Cut(v, "(")
	return strings.ToLower(strings.TrimSpace(v))
}

// WithAutoSubmitted returns raw with Auto-Submitted: auto-generated in front
// if it has no Auto-Submitted field, or raw itself. raw is a message Parse
// accepted, so a field it has isn't "no".
func WithAutoSubmitted(raw []byte) []byte {
	fields, _, err := header.Split(raw)
	if err != nil || len(header.Get(fields, "auto-submitted")) > 0 {
		return raw
	}
	return append([]byte(autoSubmitted), raw...)
}
