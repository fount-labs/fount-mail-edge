package smtp

import (
	"crypto/tls"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func eventServer(t *testing.T, o Options) (string, *TLSEventLog) {
	t.Helper()
	events := NewTLSEventLog()
	o.TLSEvents = events
	if o.Hostname == "" {
		o.Hostname = testHostname
	}
	if o.Domain == "" {
		o.Domain = testDomain
	}
	if o.Certs == nil {
		o.Certs = testCertSource(t)
	}
	if o.Store == nil {
		o.Store = &captureStore{}
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 4096
	}
	return serve(t, o), events
}

// waitEvents waits for the server to record n events; it records them after the
// connection's handshake fails, which the client may see first.
func waitEvents(t *testing.T, events *TLSEventLog, n int) []TLSEvent {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := events.Events()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d TLS events, have %d: %+v", n, len(got), got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// noAddresses fails if an event's JSON holds either address the tests connect
// with: the PROXY header's source, or the loopback socket.
func noAddresses(t *testing.T, events []TLSEvent) {
	t.Helper()
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"198.51.100.7", "203.0.113.1", "127.0.0.1", "192.0.2.9"} {
		if strings.Contains(string(raw), ip) {
			t.Fatalf("a TLS event records the address %s: %s", ip, raw)
		}
	}
}

// A client whose only suite the server lacks fails the handshake, and the event
// shows what it offered.
func TestFailedHandshakeRecordsTheClientHello(t *testing.T) {
	ec, rs := dualCerts(t)
	addr, events := eventServer(t, Options{Certs: staticCert{ec}, RSACerts: staticCert{rs}})

	c := dial(t, addr)
	c.send("EHLO mail-eastus.outbound.protection.outlook.com")
	c.expect("250")
	c.send("STARTTLS")
	c.expect("220")
	tc := tls.Client(c.conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         testHostname,
		MaxVersion:         tls.VersionTLS12,
		CipherSuites:       []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256}, // off by default on the server
	})
	if err := tc.Handshake(); err == nil {
		t.Fatal("the handshake succeeded on a suite the server doesn't enable")
	}

	e := waitEvents(t, events, 1)[0]
	if e.Kind != TLSHandshakeFailed || e.HELO != "mail-eastus.outbound.protection.outlook.com" {
		t.Fatalf("event %+v", e)
	}
	if !strings.Contains(e.Error, "cipher suite") {
		t.Fatalf("error %q", e.Error)
	}
	h := e.ClientHello
	if h == nil || e.NoClientHello {
		t.Fatalf("no ClientHello recorded: %+v", e)
	}
	if !slices.Contains(h.CipherSuites, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256") {
		t.Fatalf("suites %v", h.CipherSuites)
	}
	if !slices.Contains(h.Versions, "TLS 1.2") || h.ServerName != testHostname || len(h.SignatureSchemes) == 0 || len(h.Groups) == 0 {
		t.Fatalf("hello %+v", h)
	}
	if !h.ExtendedMasterSecret || !h.RenegotiationInfo || !slices.Contains(h.Extensions, "extended_master_secret(23)") {
		t.Fatalf("Go's client offers EMS and renegotiation_info: %+v", h)
	}
	if e.CertsLoaded == nil || !e.CertsLoaded.ECDSA || !e.CertsLoaded.RSA {
		t.Fatalf("certs loaded %+v", e.CertsLoaded)
	}
	// No certificate shares a suite with it, so the first is served.
	if e.CertPicked != "ecdsa" || !e.CertFallback {
		t.Fatalf("picked %q, fallback %t", e.CertPicked, e.CertFallback)
	}
	noAddresses(t, events.Events())
}

// Without the RSA certificate an RSA-only client fails, and the event says so.
func TestFailedHandshakeShowsTheFallbackCertificate(t *testing.T) {
	ec, _ := dualCerts(t)
	addr, events := eventServer(t, Options{Certs: staticCert{ec}, RSACerts: notReady{}})
	if _, err := handshake(t, addr, microsoftTLS12()); err == nil {
		t.Fatal("an RSA-only client completed a handshake with no RSA certificate")
	}
	e := waitEvents(t, events, 1)[0]
	if e.CertsLoaded.RSA || e.CertPicked != "ecdsa" || !e.CertFallback {
		t.Fatalf("event %+v", e)
	}
}

// Bytes that aren't a ClientHello are recorded as such, with the first of them.
func TestNonTLSAfterSTARTTLSRecordsNoClientHello(t *testing.T) {
	addr, events := eventServer(t, Options{})
	c := dial(t, addr)
	c.send("EHLO [192.0.2.9]")
	c.expect("250")
	c.send("STARTTLS")
	c.expect("220")
	c.send("MAIL FROM:<a@example.com>")

	e := waitEvents(t, events, 1)[0]
	if e.Kind != TLSHandshakeFailed || !e.NoClientHello || e.ClientHello != nil {
		t.Fatalf("event %+v", e)
	}
	if e.FirstBytes != "4d41494c2046524f" { // "MAIL FRO", and none of the address
		t.Fatalf("first bytes %q", e.FirstBytes)
	}
	if e.HELO != "[address literal]" || e.CertPicked != "" {
		t.Fatalf("event %+v", e)
	}
	noAddresses(t, events.Events())
}

// A client that goes quiet after STARTTLS times out; the error names no address.
func TestHandshakeTimeoutRecordsNoAddress(t *testing.T) {
	addr, events := eventServer(t, Options{Idle: 200 * time.Millisecond})
	c := dial(t, addr)
	c.send("EHLO 192.0.2.9")
	c.expect("250")
	c.send("STARTTLS")
	c.expect("220")

	e := waitEvents(t, events, 1)[0]
	if !e.NoClientHello || e.FirstBytes != "" || !strings.Contains(e.Error, "timeout") {
		t.Fatalf("event %+v", e)
	}
	if e.HELO != "(address)" {
		t.Fatalf("helo %q", e.HELO)
	}
	noAddresses(t, events.Events())
}

// A plaintext MAIL is refused with 530 and recorded once per connection.
func TestPlaintextMailRecordsA530Event(t *testing.T) {
	addr, events := eventServer(t, Options{})
	c := dial(t, addr)
	c.send("EHLO sender.example")
	c.expect("250")
	c.send("MAIL FROM:<someone@example.com>")
	c.expect("530")
	c.send("RCPT TO:<x@fountbox.com>")
	c.expect("530")

	c2 := dial(t, addr)
	c2.send("HELO other.example")
	c2.expect("250")
	c2.send("DATA")
	c2.expect("530")

	got := waitEvents(t, events, 2)
	if len(got) != 2 {
		t.Fatalf("want one event per connection, got %+v", got)
	}
	newest, oldest := got[0], got[1]
	if oldest.Kind != TLSPlaintextRefused || oldest.Verb != "MAIL" || oldest.HELO != "sender.example" || oldest.Greeting != "EHLO" ||
		!*oldest.StartTLSAdvertised || *oldest.StartTLSAttempted {
		t.Fatalf("event %+v", oldest)
	}
	if newest.Verb != "DATA" || newest.Greeting != "HELO" || *newest.StartTLSAdvertised {
		t.Fatalf("event %+v", newest)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "someone@example.com") || strings.Contains(string(raw), "x@fountbox.com") {
		t.Fatalf("a TLS event records an envelope address: %s", raw)
	}
	noAddresses(t, got)
}

func TestTLSEventLogKeepsTheNewest(t *testing.T) {
	l := NewTLSEventLog()
	for i := range maxTLSEvents + 5 {
		l.add(TLSEvent{Kind: TLSPlaintextRefused, Verb: string(rune('a' + i%26)), HELO: strings.Repeat("x", i)})
	}
	got := l.Events()
	if len(got) != maxTLSEvents {
		t.Fatalf("%d events", len(got))
	}
	if len(got[0].HELO) != maxTLSEvents+4 || len(got[len(got)-1].HELO) != 5 {
		t.Fatalf("newest %d, oldest %d", len(got[0].HELO), len(got[len(got)-1].HELO))
	}
	select {
	case <-l.Changed():
	default:
		t.Fatal("no change signalled")
	}
}

func TestClientHelloListsAreCapped(t *testing.T) {
	suites := make([]uint16, 300)
	for i := range suites {
		suites[i] = uint16(0x1000 + i)
	}
	h := summarizeHello(&tls.ClientHelloInfo{CipherSuites: suites, ServerName: strings.Repeat("a", 1000), Extensions: []uint16{23, 0xff01, 0x9999}})
	if len(h.CipherSuites) != maxEventList+1 || h.CipherSuites[maxEventList] != "... 236 more" || len(h.ServerName) != maxEventString {
		t.Fatalf("%d suites, last %q, sni %d", len(h.CipherSuites), h.CipherSuites[len(h.CipherSuites)-1], len(h.ServerName))
	}
	if !h.ExtendedMasterSecret || !h.RenegotiationInfo || !slices.Equal(h.Extensions, []string{"extended_master_secret(23)", "renegotiation_info(65281)", "0x9999"}) {
		t.Fatalf("%+v", h)
	}
}

func TestFirstBytesShowNoAddress(t *testing.T) {
	record := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}
	if got := firstBytesShown(record); len(got) != 16 {
		t.Fatalf("a TLS record shows %d bytes", len(got))
	}
	if got := string(firstBytesShown([]byte("RCPT TO:<x@fount"))); got != "RCPT TO:" {
		t.Fatalf("plaintext shows %q", got)
	}
}
