package smtp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// TLS events are a diagnostic record of the STARTTLS handshakes that failed and
// the plaintext mail commands refused with 530, so an operator can see why a
// sender can't set up TLS: /operator/status publishes them as tls_events. The
// edge has no logs an operator can read, and a failed handshake otherwise just
// closes the connection.
//
// They hold no IP address, envelope address, or message content: only the time,
// the HELO name the sending server gave (an address literal is replaced), the
// handshake's error with any socket address cut out, and what the ClientHello
// offered. Memory is bounded: maxTLSEvents events, each list and string capped.

// The kinds of TLS event.
const (
	TLSHandshakeFailed  = "handshake_failed"
	TLSPlaintextRefused = "plaintext_refused"
)

const (
	maxTLSEvents     = 32
	maxEventList     = 64
	maxEventString   = 255
	maxEventError    = 512
	maxFirstBytes    = 16
	maxPlainBytes    = 8 // of bytes that aren't a TLS record: an SMTP verb, never the address after it
	extEMS           = 23
	extRenegotiation = 0xff01
)

// TLSEvent is one failed STARTTLS handshake or one refused plaintext mail command.
type TLSEvent struct {
	Kind string `json:"kind"`
	Time string `json:"time"` // RFC 3339, UTC, whole seconds
	HELO string `json:"helo,omitempty"`

	// plaintext_refused: the first MAIL, RCPT or DATA a connection sent before
	// TLS. Greeting is the client's last EHLO or HELO; only EHLO's reply lists
	// STARTTLS, so StartTLSAdvertised is false after HELO or with no greeting.
	Verb               string `json:"verb,omitempty"`
	Greeting           string `json:"greeting,omitempty"`
	StartTLSAdvertised *bool  `json:"starttls_advertised,omitempty"`
	StartTLSAttempted  *bool  `json:"starttls_attempted,omitempty"`

	// handshake_failed.
	Error         string       `json:"error,omitempty"`
	HandshakeMS   int64        `json:"handshake_ms,omitempty"`
	ClientHello   *ClientHello `json:"client_hello,omitempty"`
	NoClientHello bool         `json:"no_client_hello,omitempty"`
	FirstBytes    string       `json:"first_bytes,omitempty"` // hex, when no ClientHello was parsed
	CertsLoaded   *CertsLoaded `json:"certs_loaded,omitempty"`
	CertPicked    string       `json:"cert_picked,omitempty"`   // "ecdsa" or "rsa"; absent if the handshake failed before choosing
	CertFallback  bool         `json:"cert_fallback,omitempty"` // no certificate suited the client, so the first was served
}

// CertsLoaded is which STARTTLS certificates the server held for the handshake.
type CertsLoaded struct {
	ECDSA bool `json:"ecdsa"`
	RSA   bool `json:"rsa"`
}

// ClientHello is what a client offered, as Go parsed it. For a client below TLS
// 1.3, Versions is extrapolated from its maximum version.
type ClientHello struct {
	Versions             []string `json:"versions"`
	CipherSuites         []string `json:"cipher_suites"`
	SignatureSchemes     []string `json:"signature_schemes"`
	Groups               []string `json:"groups"`
	PointFormats         []string `json:"point_formats"`
	ServerName           string   `json:"server_name,omitempty"`
	ALPN                 []string `json:"alpn,omitempty"`
	Extensions           []string `json:"extensions"`
	ExtendedMasterSecret bool     `json:"extended_master_secret"`
	RenegotiationInfo    bool     `json:"renegotiation_info"`
	HelloRetryRequest    bool     `json:"hello_retry_request,omitempty"`
}

// TLSEventLog keeps the latest maxTLSEvents events in memory.
type TLSEventLog struct {
	mu      sync.Mutex
	ring    [maxTLSEvents]TLSEvent
	next, n int
	changed chan struct{}
	now     func() time.Time
}

func NewTLSEventLog() *TLSEventLog {
	return &TLSEventLog{changed: make(chan struct{}, 1), now: time.Now}
}

// Events returns the log's events, newest first.
func (l *TLSEventLog) Events() []TLSEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]TLSEvent, 0, l.n)
	for i := 1; i <= l.n; i++ {
		out = append(out, l.ring[(l.next-i+maxTLSEvents)%maxTLSEvents])
	}
	return out
}

// Changed receives after an event is added. Several adds may coalesce into one.
func (l *TLSEventLog) Changed() <-chan struct{} { return l.changed }

func (l *TLSEventLog) add(e TLSEvent) {
	l.mu.Lock()
	e.Time = l.now().UTC().Truncate(time.Second).Format(time.RFC3339)
	l.ring[l.next] = e
	l.next = (l.next + 1) % maxTLSEvents
	if l.n < maxTLSEvents {
		l.n++
	}
	l.mu.Unlock()
	select {
	case l.changed <- struct{}{}:
	default:
	}
}

// handshakeObs is what one STARTTLS handshake's callbacks saw.
type handshakeObs struct {
	hello    *ClientHello
	picked   string
	fallback bool
	loaded   CertsLoaded
}

func (o *handshakeObs) sawHello(h *tls.ClientHelloInfo) {
	o.hello = summarizeHello(h)
}

func (o *handshakeObs) sawPick(c *tls.Certificate, fallback bool) {
	o.picked, o.fallback = keyKind(c), fallback
}

func keyKind(c *tls.Certificate) string {
	s, ok := c.PrivateKey.(crypto.Signer)
	if !ok {
		return "unknown"
	}
	switch s.Public().(type) {
	case *ecdsa.PublicKey:
		return "ecdsa"
	case *rsa.PublicKey:
		return "rsa"
	case ed25519.PublicKey:
		return "ed25519"
	default:
		return "unknown"
	}
}

func summarizeHello(h *tls.ClientHelloInfo) *ClientHello {
	out := &ClientHello{
		Versions:          names(h.SupportedVersions, tls.VersionName),
		CipherSuites:      names(h.CipherSuites, tls.CipherSuiteName),
		SignatureSchemes:  names(h.SignatureSchemes, func(s tls.SignatureScheme) string { return s.String() }),
		Groups:            names(h.SupportedCurves, func(c tls.CurveID) string { return c.String() }),
		PointFormats:      names(h.SupportedPoints, pointFormatName),
		ServerName:        scrubName(h.ServerName),
		ALPN:              names(h.SupportedProtos, func(p string) string { return capString(p, 64) }),
		Extensions:        names(h.Extensions, extensionName),
		HelloRetryRequest: h.HelloRetryRequest,
	}
	out.ExtendedMasterSecret = slices.Contains(h.Extensions, extEMS)
	out.RenegotiationInfo = slices.Contains(h.Extensions, extRenegotiation) ||
		slices.Contains(h.CipherSuites, 0x00ff) // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
	return out
}

func names[T any](in []T, name func(T) string) []string {
	out := make([]string, 0, min(len(in), maxEventList))
	for i, v := range in {
		if i == maxEventList {
			out = append(out, fmt.Sprintf("... %d more", len(in)-maxEventList))
			break
		}
		out = append(out, name(v))
	}
	return out
}

func pointFormatName(p uint8) string {
	switch p {
	case 0:
		return "uncompressed"
	case 1:
		return "ansiX962_compressed_prime"
	case 2:
		return "ansiX962_compressed_char2"
	}
	return fmt.Sprintf("0x%02x", p)
}

var extensionNames = map[uint16]string{
	0: "server_name", 1: "max_fragment_length", 5: "status_request", 10: "supported_groups",
	11: "ec_point_formats", 13: "signature_algorithms", 16: "alpn", 17: "status_request_v2",
	18: "signed_certificate_timestamp", 21: "padding", 22: "encrypt_then_mac",
	23: "extended_master_secret", 27: "compress_certificate", 28: "record_size_limit",
	35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions",
	44: "cookie", 45: "psk_key_exchange_modes", 47: "certificate_authorities",
	49: "post_handshake_auth", 50: "signature_algorithms_cert", 51: "key_share",
	13172: "next_protocol_negotiation", 17513: "application_settings", 0xfe0d: "encrypted_client_hello",
	0xff01: "renegotiation_info",
}

func extensionName(id uint16) string {
	if n, ok := extensionNames[id]; ok {
		return fmt.Sprintf("%s(%d)", n, id)
	}
	return fmt.Sprintf("0x%04x", id)
}

func capString(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

// scrubName keeps a HELO name or SNI, unless it's an IP address: an address
// literal like [192.0.2.1], or a bare address some clients send.
func scrubName(s string) string {
	s = capString(s, maxEventString)
	if strings.HasPrefix(s, "[") {
		return "[address literal]"
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "(address)"
	}
	return s
}

var ipv4Pattern = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)

// scrubError is a handshake error's text without socket addresses. A read or
// write error's text names both ends of the connection.
func scrubError(err error) string {
	msg := err.Error()
	var op *net.OpError
	if errors.As(err, &op) {
		for _, a := range []net.Addr{op.Source, op.Addr} {
			if a != nil && a.String() != "" {
				msg = strings.ReplaceAll(msg, a.String(), "-")
			}
		}
	}
	msg = ipv4Pattern.ReplaceAllString(msg, "-")
	return capString(msg, maxEventError)
}

// firstBytesShown is what a TLS event shows of what a client sent instead of a
// ClientHello: up to maxFirstBytes of a TLS record, or maxPlainBytes of anything
// else, which may be plaintext SMTP with an envelope address after its verb.
func firstBytesShown(b []byte) []byte {
	if len(b) > 0 && b[0] >= 0x14 && b[0] <= 0x18 { // TLS record content types
		return b
	}
	return b[:min(len(b), maxPlainBytes)]
}

// firstBytesConn keeps the first bytes the TLS layer reads, to show what a
// client sent when it wasn't a ClientHello.
type firstBytesConn struct {
	net.Conn
	first []byte
}

func (c *firstBytesConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if room := maxFirstBytes - len(c.first); room > 0 && n > 0 {
		c.first = append(c.first, p[:min(n, room)]...)
	}
	return n, err
}
