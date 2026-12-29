package smtp

// An end-to-end conversation harness: a real TLS client speaks the whole SMTP
// exchange — PROXY header, greeting, EHLO, STARTTLS, handshake with the attested
// cert, MAIL/RCPT/DATA — against a live listener. The fuzz and property tests
// cover the parsers and invariants in isolation; this exercises the STARTTLS
// state machine and the "answer 250 only after the store confirms" contract that
// only a full conversation reaches (design §6, §7).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/limit"

	"github.com/fount-labs/fount-mail-edge/internal/store"
)

const (
	testHostname = "mx.fountbox.com"
	testDomain   = "fountbox.com"
)

// --- test doubles ----------------------------------------------------------

type staticCert struct{ c tls.Certificate }

func (s staticCert) Current() (*tls.Certificate, bool) { return &s.c, true }

func testCertSource(t *testing.T) CertSource {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: testHostname},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{testHostname},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return staticCert{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}}
}

type putRecord struct {
	recipient, sender string
	raw               []byte
	env               store.Envelope
}

type captureStore struct {
	mu   sync.Mutex
	puts []putRecord
	err  error // when set, Put fails (the store-not-confirmed path)
}

func (c *captureStore) Put(_ context.Context, env store.Envelope, raw []byte) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return "", c.err
	}
	c.puts = append(c.puts, putRecord{env.Recipient, env.Sender, append([]byte(nil), raw...), env})
	return "msg-" + strconv.Itoa(len(c.puts)), nil
}

func (c *captureStore) last() (putRecord, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.puts) == 0 {
		return putRecord{}, false
	}
	return c.puts[len(c.puts)-1], true
}

func (c *captureStore) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.puts)
}

// mapRecipients is a RecipientChecker backed by a fixed table; an address not in
// the table is Unknown (no catch-all).
type mapRecipients map[string]RecipientStatus

func (m mapRecipients) Status(_ context.Context, recipient string) (RecipientStatus, error) {
	if st, ok := m[strings.ToLower(recipient)]; ok {
		return st, nil
	}
	return RecipientUnknown, nil
}

func newTestServer(t *testing.T, store Storer, rc RecipientChecker, maxBytes int64) string {
	t.Helper()
	return serve(t, Options{
		Hostname:   testHostname,
		Domain:     testDomain,
		Certs:      testCertSource(t),
		Store:      store,
		Recipients: rc,
		MaxBytes:   maxBytes,
		Idle:       5 * time.Second,
	})
}

// serve binds 127.0.0.1:0, runs the server on it, and returns the address. It
// lets a test supply full Options (e.g. tiny byte budgets) beyond newTestServer's
// common shape.
func serve(t *testing.T, o Options) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(o)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	t.Cleanup(cancel)
	return ln.Addr().String()
}

// --- conversation helper ---------------------------------------------------

type convo struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// dial opens a connection, sends the single PROXY header the gateway prepends,
// and consumes the 220 greeting.
func dial(t *testing.T, addr string) *convo {
	t.Helper()
	c := dialFrom(t, addr, "TCP4", "198.51.100.7")
	c.expect("220")
	return c
}

// dialFrom connects as a source, up to and not including the first reply.
func dialFrom(t *testing.T, addr, proto, ip string) *convo {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c := &convo{t: t, conn: conn, r: bufio.NewReader(conn)}
	t.Cleanup(func() { _ = conn.Close() })
	dst := "203.0.113.1"
	if proto == "TCP6" {
		dst = "2001:db8::1"
	}
	c.send("PROXY %s %s %s 40000 25", proto, ip, dst)
	return c
}

func (c *convo) send(format string, a ...any) {
	c.t.Helper()
	if _, err := fmt.Fprintf(c.conn, format+"\r\n", a...); err != nil {
		c.t.Fatalf("send %q: %v", fmt.Sprintf(format, a...), err)
	}
}

// expect reads a (possibly multiline) reply and asserts the final line starts
// with code. It returns the whole reply joined by newlines so a caller can check
// advertised extensions.
func (c *convo) expect(code string) string {
	c.t.Helper()
	var lines []string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("read reply (want %s): %v (so far: %q)", code, err, strings.Join(lines, "\n"))
		}
		trimmed := strings.TrimRight(line, "\r\n")
		lines = append(lines, trimmed)
		if len(trimmed) < 4 || trimmed[3] == ' ' { // SMTP: '-' continues, ' ' ends
			break
		}
	}
	full := strings.Join(lines, "\n")
	if !strings.HasPrefix(lines[len(lines)-1], code) {
		c.t.Fatalf("want reply %s, got %q", code, full)
	}
	return full
}

// startTLS runs EHLO + STARTTLS and upgrades the connection, leaving the convo
// speaking TLS. It returns the plaintext EHLO reply so a caller can assert what
// was advertised before the upgrade.
func (c *convo) startTLS() string {
	c.t.Helper()
	c.send("EHLO client.example")
	reply := c.expect("250")
	c.send("STARTTLS")
	c.expect("220")
	tc := tls.Client(c.conn, &tls.Config{InsecureSkipVerify: true, ServerName: testHostname})
	if err := tc.Handshake(); err != nil {
		c.t.Fatalf("tls handshake: %v", err)
	}
	c.conn = tc
	c.r = bufio.NewReader(tc)
	return reply
}

// --- tests -----------------------------------------------------------------

func TestConversationStoresMessage(t *testing.T) {
	store := &captureStore{}
	addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)

	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("250")
	c.send("DATA")
	c.expect("354")
	// A line beginning ".." is dot-stuffed on the wire; the stored body must undo it.
	fmt.Fprint(c.conn, "Subject: hi\r\n\r\nBody line\r\n..dotted\r\n.\r\n")
	c.expect("250")
	c.send("QUIT")
	c.expect("221")

	rec, ok := store.last()
	if !ok {
		t.Fatal("no message stored after a 250")
	}
	if rec.recipient != "worker@fountbox.com" {
		t.Fatalf("recipient = %q", rec.recipient)
	}
	if rec.sender != "sender@elsewhere.com" {
		t.Fatalf("sender = %q", rec.sender)
	}
	want := "Subject: hi\r\n\r\nBody line\r\n.dotted\r\n"
	if string(rec.raw) != want {
		t.Fatalf("stored body = %q, want %q", rec.raw, want)
	}
}

// The sealed envelope carries what SPF needs: the full source address from the
// PROXY header (not the /64 the limits use) and the last EHLO name.
func TestEnvelopeCarriesClientIPAndHELO(t *testing.T) {
	for _, tc := range []struct{ proto, ip, want string }{
		{"TCP4", "198.51.100.7", "198.51.100.7"},
		{"TCP6", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6"},
		{"TCP6", "::ffff:198.51.100.8", "198.51.100.8"},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			st := &captureStore{}
			addr := newTestServer(t, st, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
			c := dialFrom(t, addr, tc.proto, tc.ip)
			c.expect("220")
			c.startTLS()
			c.send("EHLO mail.sender.example")
			c.expect("250")
			c.send("MAIL FROM:<a@sender.example>")
			c.expect("250")
			c.send("RCPT TO:<worker@fountbox.com>")
			c.expect("250")
			c.send("DATA")
			c.expect("354")
			fmt.Fprint(c.conn, "Subject: hi\r\n\r\nbody\r\n.\r\n")
			c.expect("250")

			rec, ok := st.last()
			if !ok {
				t.Fatal("nothing stored")
			}
			want := store.Envelope{
				Sender: "a@sender.example", Recipient: "worker@fountbox.com",
				ClientIP: tc.want, ClientIPFrom: store.ClientIPProxy, HELO: "mail.sender.example",
			}
			if rec.env != want {
				t.Fatalf("envelope = %+v, want %+v", rec.env, want)
			}
		})
	}
}

// A name longer than a domain can be isn't recorded, and the sender is told so.
func TestOverlongHELORefused(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{}, 4096)
	c := dial(t, addr)
	c.send("EHLO %s", strings.Repeat("a", maxHELOBytes+1))
	c.expect("501")
	c.send("EHLO client.example")
	c.expect("250")
}

// Before TLS the server offers STARTTLS; after the upgrade it must not re-offer
// it, and it advertises SIZE instead.
func TestEHLOAdvertisesSTARTTLSOnlyBeforeTLS(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{}, 4096)
	c := dial(t, addr)

	plain := c.startTLS()
	if !strings.Contains(plain, "STARTTLS") {
		t.Fatalf("plaintext EHLO must advertise STARTTLS, got %q", plain)
	}
	c.send("EHLO client.example")
	secure := c.expect("250")
	if strings.Contains(secure, "STARTTLS") {
		t.Fatalf("post-TLS EHLO must not re-advertise STARTTLS, got %q", secure)
	}
	if !strings.Contains(secure, "SIZE") {
		t.Fatalf("post-TLS EHLO must advertise SIZE, got %q", secure)
	}
}

// MAIL/RCPT/DATA before STARTTLS are refused with 530 (TLS is mandatory, §6).
func TestMailBeforeSTARTTLSRejected(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{}, 4096)
	c := dial(t, addr)
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<a@elsewhere.com>")
	c.expect("530")
}

// RCPT applies the no-catch-all and entitlement rules (§4, §6): unknown, expired
// and base mailboxes all bounce 550, only an accepting worker address gets 250.
func TestRecipientStatusEnforced(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{
		"live@fountbox.com":         RecipientAccepting,
		"dead@fountbox.com":         RecipientExpired,
		"mbx-0123abcd@fountbox.com": RecipientAccepting,
	}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")

	c.send("RCPT TO:<nobody@fountbox.com>") // not in the table
	c.expect("550")
	c.send("RCPT TO:<dead@fountbox.com>") // entitlement lapsed
	c.expect("550")
	c.send("RCPT TO:<elsewhere@notours.com>") // wrong domain
	c.expect("550")
	c.send("RCPT TO:<MBX-0123abcd@fountbox.com>") // a base mailbox: it holds keys, nothing reads its mail
	c.expect("550 5.1.1")
	c.send("RCPT TO:<live@fountbox.com>") // accepting
	c.expect("250")
}

// A body past MaxBytes is refused 552 and nothing is stored.
func TestMessageTooLargeRejected(t *testing.T) {
	store := &captureStore{}
	addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 64)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("250")
	c.send("DATA")
	c.expect("354")
	fmt.Fprint(c.conn, strings.Repeat("A", 200)+"\r\n.\r\n")
	c.expect("552")
	if _, ok := store.last(); ok {
		t.Fatal("an over-size message must not be stored")
	}
}

// startData runs a conversation up to the DATA prompt.
func (c *convo) startData() {
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("250")
	c.send("DATA")
	c.expect("354")
}

// expectClosed fails unless the server has closed the connection.
func (c *convo) expectClosed(t *testing.T) {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := c.r.ReadString('\n'); err == nil {
		t.Fatalf("connection still open, read %q", line)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection still open")
	}
}

// Text past an overrun must not run as commands. Before, MAIL/RCPT/DATA inside an
// oversize body became a new transaction under this connection's source IP.
func TestOverrunClosesConnection(t *testing.T) {
	store := &captureStore{}
	addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting, "other@fountbox.com": RecipientAccepting}, 64)
	c := dial(t, addr)
	c.startData()
	fmt.Fprint(c.conn, strings.Repeat("A", 200)+"\r\nMAIL FROM:<x@elsewhere.com>\r\nRCPT TO:<other@fountbox.com>\r\nDATA\r\nhidden\r\n.\r\n")
	c.expect("552")
	c.expectClosed(t)
	if n := store.count(); n != 0 {
		t.Fatalf("stored %d messages from an overrun", n)
	}
}

// A bare line ending can't close a message, and the text after it can't become a
// second transaction.
func TestBareNewlinesInDataRejected(t *testing.T) {
	const hidden = "MAIL FROM:<x@elsewhere.com>\r\nRCPT TO:<worker@fountbox.com>\r\nDATA\r\nhidden\r\n.\r\n"
	for name, ending := range map[string]string{
		"LF dot CRLF":   "first\n.\r\n",
		"CRLF dot LF":   "first\r\n.\n",
		"LF dot LF":     "first\n.\n",
		"bare CR":       "fir\rst\r\n.\r\n",
		"CR dot CRLF":   "first\r.\r\n",
		"bare LF alone": "first\nsecond\r\n.\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			store := &captureStore{}
			addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
			c := dial(t, addr)
			c.startData()
			fmt.Fprint(c.conn, ending+hidden)
			c.expect("554")
			c.expectClosed(t)
			if n := store.count(); n != 0 {
				t.Fatalf("stored %d messages", n)
			}
		})
	}
}

// A message exactly at the cap fits, and one byte more doesn't.
func TestSizeCapBoundary(t *testing.T) {
	line := strings.Repeat("A", 62) + "\r\n" // 64 bytes
	for _, tc := range []struct {
		body string
		want string
	}{
		{line, "250"},
		{"x" + line, "552"},
	} {
		store := &captureStore{}
		addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 64)
		c := dial(t, addr)
		c.startData()
		fmt.Fprint(c.conn, tc.body+".\r\n")
		c.expect(tc.want)
	}
}

// A dot-stuffed line ending exactly at the cap fits once unstuffed.
func TestDotStuffedLineAtCap(t *testing.T) {
	store := &captureStore{}
	addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 64)
	c := dial(t, addr)
	c.startData()
	body := "." + "." + strings.Repeat("A", 61) + "\r\n" // 64 bytes unstuffed
	fmt.Fprint(c.conn, body+".\r\n")
	c.expect("250")
	if got, ok := store.last(); !ok || len(got.raw) != 64 {
		t.Fatalf("stored %d bytes, ok=%v", len(got.raw), ok)
	}
}

// Only the first recipient can be accepted, so a sender is never told 250 for a
// recipient that won't be stored.
func TestSecondRecipientDeferred(t *testing.T) {
	store := &captureStore{}
	addr := newTestServer(t, store, mapRecipients{"one@fountbox.com": RecipientAccepting, "two@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<one@fountbox.com>")
	c.expect("250")
	c.send("RCPT TO:<two@fountbox.com>")
	if got := c.expect("452"); !strings.Contains(got, "4.5.3") {
		t.Fatalf("reply = %q", got)
	}
	c.send("DATA")
	c.expect("354")
	fmt.Fprint(c.conn, "body\r\n.\r\n")
	c.expect("250")
	if got, _ := store.last(); got.recipient != "one@fountbox.com" {
		t.Fatalf("stored for %q", got.recipient)
	}

	// The sender's retry of the second recipient goes through on the same connection.
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<two@fountbox.com>")
	c.expect("250")
	c.send("DATA")
	c.expect("354")
	fmt.Fprint(c.conn, "body\r\n.\r\n")
	c.expect("250")
	if got, _ := store.last(); got.recipient != "two@fountbox.com" {
		t.Fatalf("stored for %q", got.recipient)
	}
	if n := store.count(); n != 2 {
		t.Fatalf("stored %d, want 2", n)
	}
}

// A failed store ends the transaction, so a retry can name its recipient again.
func TestFailedStoreEndsTransaction(t *testing.T) {
	store := &captureStore{err: errors.New("s3 unavailable")}
	addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startData()
	fmt.Fprint(c.conn, "body\r\n.\r\n")
	c.expect("452")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("503")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("250")
}

// countingReader serves one long line with no LF and counts what was taken. It
// ends rather than running forever, so a read with no cap fails its test instead
// of filling this machine's memory.
type countingReader struct{ n int64 }

func (r *countingReader) Read(p []byte) (int, error) {
	if r.n >= 64<<20 {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = 'A'
	}
	r.n += int64(len(p))
	return len(p), nil
}

// The line cap has to stop the read, not check it afterwards: a peer that never
// sends LF would otherwise fill memory before the check ever ran.
func TestLineCapStopsTheRead(t *testing.T) {
	src := &countingReader{}
	se := &session{r: bufio.NewReader(src)}
	if _, err := se.readLine(); !errors.Is(err, errLineTooLong) {
		t.Fatalf("err = %v", err)
	}
	if src.n > 2*maxLineBytes {
		t.Fatalf("read %d bytes for a %d byte cap", src.n, maxLineBytes)
	}
}

func TestLongestCommandLineAccepted(t *testing.T) {
	line := strings.Repeat("A", maxLineBytes-2) + "\r\n"
	se := &session{r: bufio.NewReader(strings.NewReader(line))}
	if got, err := se.readLine(); err != nil || len(got) != maxLineBytes-2 {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
	se = &session{r: bufio.NewReader(strings.NewReader("A" + line))}
	if _, err := se.readLine(); !errors.Is(err, errLineTooLong) {
		t.Fatalf("err = %v", err)
	}
}

// DATA is bounded the same way: an endless line stops at the message cap.
func TestDataCapStopsTheRead(t *testing.T) {
	const maxBytes = 1 << 20
	src := &countingReader{}
	se := &session{s: &Server{opt: Options{MaxBytes: maxBytes}}, r: bufio.NewReader(src)}
	if _, err := se.readData(); !errors.Is(err, errTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if src.n > maxBytes+2*4096 {
		t.Fatalf("read %d bytes for a %d byte cap", src.n, maxBytes)
	}
}

// When the store does not confirm the write, the edge must answer 452 (retry),
// never 250 — a 250 the sender trusts means the mail is durably stored (§7).
func TestStoreFailureDoesNotAck(t *testing.T) {
	store := &captureStore{err: errors.New("s3 unavailable")}
	addr := newTestServer(t, store, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<sender@elsewhere.com>")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("250")
	c.send("DATA")
	c.expect("354")
	fmt.Fprint(c.conn, "body\r\n.\r\n")
	c.expect("452")
}

// A failed store logs only its class. Its text can hold the recipient and the
// mailbox's S3 key, and a sender can trigger it by filling a mailbox (§4).
func TestStoreFailureLogsNoAddress(t *testing.T) {
	buf := &lockedBuffer{}
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	cause := fmt.Errorf("blob put: s3: PUT \"edge/mail/0a1b2c/ff\" for worker@fountbox.com: %w", store.ErrMailboxFull)
	addr := newTestServer(t, &captureStore{err: cause}, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	if got := c.deliver("sender@elsewhere.com", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "452") {
		t.Fatalf("reply = %q, want 452", got)
	}
	c.send("QUIT")
	c.expect("221")

	out := buf.String()
	for _, leak := range []string{"worker", "fountbox.com", "elsewhere.com", "0a1b2c", "edge/mail"} {
		if strings.Contains(out, leak) {
			t.Errorf("log carries %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "smtp: store failed: mailbox-full") {
		t.Errorf("log lacks the error class: %q", out)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A routing write that lost a race with another edge asks for a retry, with 451.
func TestStoreConflictAsksForARetry(t *testing.T) {
	st := &captureStore{err: fmt.Errorf("sequence: %w", store.ErrConflict)}
	addr := newTestServer(t, st, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	if got := c.deliver("sender@elsewhere.com", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "451") {
		t.Fatalf("reply = %q, want 451", got)
	}
}

// A connection with no PROXY header (the gateway always prepends one) is dropped
// without a greeting (§6).
func TestMissingProxyHeaderDropped(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{}, 4096)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Send a command that is not a valid PROXY header; the server closes.
	if _, err := fmt.Fprint(conn, "EHLO client.example\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("server must not greet a connection without a PROXY header")
	}
}

// deliver runs MAIL/RCPT/DATA for a one-line body from the given sender and
// returns the DATA reply code's first line, so a test can assert 250 vs 452.
func (c *convo) deliver(from, to, body string) string {
	c.t.Helper()
	c.send("MAIL FROM:<%s>", from)
	c.expect("250")
	c.send("RCPT TO:<%s>", to)
	c.expect("250")
	c.send("DATA")
	c.expect("354")
	fmt.Fprintf(c.conn, "%s\r\n.\r\n", body)
	line, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read DATA reply: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

// A source IP that pushes more than its byte budget in the window is answered
// 452 (retry later), not 250, and the over-budget message is never stored (§6).
func TestPerIPByteBudgetThrottles(t *testing.T) {
	store := &captureStore{}
	addr := serve(t, Options{
		Hostname:   testHostname,
		Domain:     testDomain,
		Certs:      testCertSource(t),
		Store:      store,
		Recipients: mapRecipients{"worker@fountbox.com": RecipientAccepting},
		MaxBytes:   4096,
		Idle:       5 * time.Second,
		PerIP:      limit.New(0, 10), // 10-byte budget, no refill in-test
	})
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")

	// "body" + CRLF is 6 bytes: the first fits the 10-byte budget, the second
	// (another 6) exceeds the remaining 4 and is refused.
	if got := c.deliver("s@a.example", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "250") {
		t.Fatalf("first message reply = %q, want 250", got)
	}
	if got := c.deliver("s@a.example", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "452") {
		t.Fatalf("over-budget message reply = %q, want 452", got)
	}
	if n := store.count(); n != 1 {
		t.Fatalf("stored %d messages, want 1 (the over-budget one must not be stored)", n)
	}
}

// The per-sender-domain budget is keyed on the envelope sender's domain, so two
// senders in the same domain share it while a different domain is unaffected.
func TestPerSenderDomainByteBudgetThrottles(t *testing.T) {
	store := &captureStore{}
	addr := serve(t, Options{
		Hostname:   testHostname,
		Domain:     testDomain,
		Certs:      testCertSource(t),
		Store:      store,
		Recipients: mapRecipients{"worker@fountbox.com": RecipientAccepting},
		MaxBytes:   4096,
		Idle:       5 * time.Second,
		PerSender:  limit.New(0, 10),  // shared 10-byte budget per sender domain
		PerIP:      limit.New(0, 1e9), // keep the IP budget out of the way
	})
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")

	if got := c.deliver("alice@flood.example", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "250") {
		t.Fatalf("first message reply = %q, want 250", got)
	}
	// A different local part, same domain: the domain budget is already spent.
	if got := c.deliver("bob@flood.example", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "452") {
		t.Fatalf("same-domain over-budget reply = %q, want 452", got)
	}
	// A different domain has its own budget and still delivers.
	if got := c.deliver("carol@other.example", "worker@fountbox.com", "body"); !strings.HasPrefix(got, "250") {
		t.Fatalf("different-domain reply = %q, want 250", got)
	}
}

func limitOptions(t *testing.T, st Storer) Options {
	t.Helper()
	return Options{
		Hostname:   testHostname,
		Domain:     testDomain,
		Certs:      testCertSource(t),
		Store:      st,
		Recipients: mapRecipients{"worker@fountbox.com": RecipientAccepting},
		MaxBytes:   4096,
		Idle:       5 * time.Second,
	}
}

func TestOneSourceCantHoldEverySlot(t *testing.T) {
	o := limitOptions(t, &captureStore{})
	o.MaxPerIP = 2
	addr := serve(t, o)
	first := dialFrom(t, addr, "TCP4", "198.51.100.7")
	first.expect("220")
	second := dialFrom(t, addr, "TCP4", "198.51.100.7")
	second.expect("220")
	over := dialFrom(t, addr, "TCP4", "198.51.100.7")
	over.expect("421")
	over.expectClosed(t)
	dialFrom(t, addr, "TCP4", "198.51.100.8").expect("220")

	// A slot comes back when its connection ends.
	first.send("QUIT")
	first.expect("221")
	first.expectClosed(t)
	for range 50 {
		c := dialFrom(t, addr, "TCP4", "198.51.100.7")
		line, err := c.r.ReadString('\n')
		if err == nil && strings.HasPrefix(line, "220") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the slot never came back")
}

func TestIPv6SourcesCountByNetwork(t *testing.T) {
	o := limitOptions(t, &captureStore{})
	o.MaxPerIP = 1
	addr := serve(t, o)
	dialFrom(t, addr, "TCP6", "2001:db8:1:2::1").expect("220")
	dialFrom(t, addr, "TCP6", "2001:db8:1:2::2").expect("421")
	dialFrom(t, addr, "TCP6", "2001:db8:1:3::1").expect("220")
}

func TestMappedIPv4CountsAsIPv4(t *testing.T) {
	o := limitOptions(t, &captureStore{})
	o.MaxPerIP = 1
	addr := serve(t, o)
	dialFrom(t, addr, "TCP4", "198.51.100.9").expect("220")
	dialFrom(t, addr, "TCP6", "::ffff:198.51.100.9").expect("421")
}

func TestBadProxySourceDropped(t *testing.T) {
	c := dialFrom(t, serve(t, limitOptions(t, &captureStore{})), "TCP4", "not-an-ip")
	c.expectClosed(t)
}

func TestRecipientMissesRunOut(t *testing.T) {
	o := limitOptions(t, &captureStore{})
	o.PerIPMisses = limit.New(0, 2)
	addr := serve(t, o)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<s@elsewhere.com>")
	c.expect("250")
	for _, to := range []string{"a@fountbox.com", "b@elsewhere.com"} {
		c.send("RCPT TO:<%s>", to)
		c.expect("550")
	}
	c.send("RCPT TO:<c@fountbox.com>")
	c.expect("421")
	c.expectClosed(t)
}

func TestRcptNeedsMail(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("503")
	c.send("RCPT TO:<nobody@fountbox.com>")
	c.expect("503")
	c.send("MAIL FROM:<s@elsewhere.com>")
	c.expect("250")
	c.send("RSET")
	c.expect("250")
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("503")
}

// Bounces arrive with an empty sender, so that can't read as "no MAIL".
func TestNullSenderCanDeliver(t *testing.T) {
	st := &captureStore{}
	addr := newTestServer(t, st, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	if got := c.deliver("", "worker@fountbox.com", "bounce"); !strings.HasPrefix(got, "250") {
		t.Fatalf("reply = %q", got)
	}
}

func TestEmptyMessagesCountAgainstTheSource(t *testing.T) {
	st := &captureStore{}
	o := limitOptions(t, st)
	o.PerIPMessages = limit.New(0, 2)
	addr := serve(t, o)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	for i, want := range []string{"250", "250", "452"} {
		if got := c.deliver(fmt.Sprintf("s@domain%d.example", i), "worker@fountbox.com", ""); !strings.HasPrefix(got, want) {
			t.Fatalf("message %d: reply = %q, want %s", i, got, want)
		}
	}
	if st.count() != 2 {
		t.Fatalf("stored %d", st.count())
	}
}

func TestLongSenderDomainRefused(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.startTLS()
	c.send("EHLO client.example")
	c.expect("250")
	c.send("MAIL FROM:<s@%s>", strings.Repeat("a", maxDomainBytes+1))
	c.expect("553")
	c.send("MAIL FROM:<s@%s>", strings.Repeat("a", maxDomainBytes))
	c.expect("250")
}

// A sender that keeps moving outlives the idle timeout. This takes over 2x Idle.
func TestSlowSenderFinishes(t *testing.T) {
	st := &captureStore{}
	o := limitOptions(t, st)
	o.Idle = 300 * time.Millisecond
	addr := serve(t, o)
	c := dial(t, addr)
	c.startData()
	for range 8 {
		time.Sleep(100 * time.Millisecond)
		fmt.Fprint(c.conn, "more\r\n")
	}
	fmt.Fprint(c.conn, ".\r\n")
	c.expect("250")
}

func TestIdleSenderIsDropped(t *testing.T) {
	o := limitOptions(t, &captureStore{})
	o.Idle = 100 * time.Millisecond
	c := dial(t, serve(t, o))
	c.expectClosed(t)
}

func TestTrickleHitsTheSessionLimit(t *testing.T) {
	o := limitOptions(t, &captureStore{})
	o.Idle = 300 * time.Millisecond
	o.MaxSession = 500 * time.Millisecond
	c := dial(t, serve(t, o))
	start := time.Now()
	for time.Since(start) < 3*time.Second {
		time.Sleep(100 * time.Millisecond)
		if _, err := fmt.Fprint(c.conn, "NOOP\r\n"); err != nil {
			break
		}
		if _, err := c.r.ReadString('\n'); err != nil {
			return
		}
	}
	t.Fatal("the connection outlived its limit")
}

// Anything over the line cap ends the connection rather than running as a command.
func TestOverlongCommandDropped(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{}, 4096)
	c := dial(t, addr)
	c.send("NOOP %s", strings.Repeat("A", maxLineBytes-len("NOOP \r\n")))
	c.expect("250")
	c.send("NOOP %s", strings.Repeat("A", maxLineBytes-len("NOOP \r\n")+1))
	c.expectClosed(t)
}

// A command line must end in CRLF with no other CR or LF, or a sender and the edge
// could disagree about where one command ends.
func TestBareNewlinesInCommandsDropped(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{}, 4096)
	for _, line := range []string{"NOOP\n", "NO\rOP\r\n", "NOOP\nNOOP\r\n"} {
		c := dial(t, addr)
		fmt.Fprint(c.conn, line)
		c.expectClosed(t)
	}
}

// Bytes sent in the clear behind STARTTLS must not run as commands inside TLS. A
// sender can't protect them, so a relay in the path could have put them there.
func TestCommandsPipelinedBehindSTARTTLSAreDiscarded(t *testing.T) {
	addr := newTestServer(t, &captureStore{}, mapRecipients{"worker@fountbox.com": RecipientAccepting}, 4096)
	c := dial(t, addr)
	c.send("EHLO client.example")
	c.expect("250")
	fmt.Fprint(c.conn, "STARTTLS\r\nMAIL FROM:<planted@elsewhere.com>\r\n")
	c.expect("220")
	tc := tls.Client(c.conn, &tls.Config{InsecureSkipVerify: true, ServerName: testHostname})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.conn, c.r = tc, bufio.NewReader(tc)
	c.send("RCPT TO:<worker@fountbox.com>")
	c.expect("503")
}

// gatedStore stands in for the real store's sender gate (routing.AdmitSender): it
// stores mail from owners whose message is signed, refuses the rest, and answers
// the check failing for a message marked so.
type gatedStore struct {
	captureStore
	owners map[string]bool
	paused bool
}

func (g *gatedStore) Put(ctx context.Context, env store.Envelope, raw []byte) (string, error) {
	switch {
	case bytes.Contains(raw, []byte("X-Test: check-fails")):
		return "", fmt.Errorf("%w: DNS", store.ErrSenderUnchecked)
	case !bytes.Contains(raw, []byte("DKIM-Signature:")):
		return "", store.ErrSenderRefused
	}
	from := ""
	for line := range strings.SplitSeq(string(raw), "\r\n") {
		if v, ok := strings.CutPrefix(line, "From: "); ok {
			from = strings.Trim(v, "<>")
		}
	}
	if !g.owners[from] {
		return "", store.ErrSenderRefused
	}
	if g.paused {
		return "", store.ErrAgentPaused
	}
	return g.captureStore.Put(ctx, env, raw)
}

// An email agent takes mail only from its owners, proved by signature. A refusal
// is a 550 that names no address, and a check that couldn't run is a 451; neither
// stores anything.
func TestAgentTakesMailOnlyFromItsOwners(t *testing.T) {
	const agent = "ap.smith@fountbox.com"
	const notOwner = "550 5.7.1 This address only takes mail from people its owner added, sent from their own address and signed by their email provider."
	for _, tc := range []struct {
		name, msg, want string
		paused          bool
	}{
		{"an owner, signed", "DKIM-Signature: v=1\r\nFrom: jane@example.com\r\nSubject: hi\r\n\r\nbody", "250", false},
		{"an owner, the agent paused", "DKIM-Signature: v=1\r\nFrom: jane@example.com\r\nSubject: hi\r\n\r\nbody", "550 5.7.1 This agent is paused.", true},
		{"a stranger, the agent paused", "DKIM-Signature: v=1\r\nFrom: mallory@example.org\r\nSubject: hi\r\n\r\nbody", notOwner, true},
		{"a stranger, signed", "DKIM-Signature: v=1\r\nFrom: mallory@example.org\r\nSubject: hi\r\n\r\nbody", notOwner, false},
		{"an owner's From, unsigned", "From: jane@example.com\r\nSubject: hi\r\n\r\nbody", notOwner, false},
		{"the check failed", "DKIM-Signature: v=1\r\nFrom: jane@example.com\r\nX-Test: check-fails\r\n\r\nbody", "451", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &gatedStore{owners: map[string]bool{"jane@example.com": true}, paused: tc.paused}
			addr := newTestServer(t, st, mapRecipients{agent: RecipientAccepting}, 4096)
			c := dial(t, addr)
			c.startTLS()
			c.send("EHLO client.example")
			c.expect("250")
			got := c.deliver("bounce@example.com", agent, tc.msg)
			if !strings.HasPrefix(got, tc.want) {
				t.Fatalf("reply = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "@") {
				t.Fatalf("the reply names an address: %q", got)
			}
			if stored := st.count(); (tc.want == "250") != (stored == 1) {
				t.Fatalf("%d stored for a %q", stored, got)
			}
			// The session goes on: the sender can try another message.
			c.send("NOOP")
			c.expect("250")
		})
	}
}
