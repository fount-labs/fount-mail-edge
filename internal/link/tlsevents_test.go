package link

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/smtp"
)

func TestTLSEventsCrossTheLink(t *testing.T) {
	s, c := newPair(t, 1<<10)
	ctx := context.Background()
	if got := s.TLSEvents(); len(got) != 0 {
		t.Fatalf("events before any push: %+v", got)
	}
	events := []smtp.TLSEvent{
		{Kind: smtp.TLSHandshakeFailed, Time: "2026-12-10T22:00:01Z", Error: "tls: no cipher suite supported by both client and server"},
		{Kind: smtp.TLSPlaintextRefused, Time: "2026-12-10T22:00:00Z", Verb: "MAIL"},
	}
	if err := c.PushTLSEvents(ctx, events); err != nil {
		t.Fatal(err)
	}
	got := s.TLSEvents()
	if len(got) != 2 || got[0].Error != events[0].Error || got[1].Verb != "MAIL" {
		t.Fatalf("core holds %+v", got)
	}

	// A push replaces what core held, and core keeps no more than front would.
	many := make([]smtp.TLSEvent, 40)
	for i := range many {
		many[i] = smtp.TLSEvent{Kind: smtp.TLSPlaintextRefused, Verb: "RCPT"}
	}
	if err := c.PushTLSEvents(ctx, many); err != nil {
		t.Fatal(err)
	}
	if got := s.TLSEvents(); len(got) != maxTLSEvents || got[0].Verb != "RCPT" {
		t.Fatalf("core holds %d events", len(got))
	}

	resp, err := http.Post(c.Base+"/link/tls-events", "application/json", strings.NewReader("{"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a malformed push answered %d", resp.StatusCode)
	}
}
