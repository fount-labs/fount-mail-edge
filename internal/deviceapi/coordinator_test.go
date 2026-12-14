package deviceapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/generation"
	"github.com/fount-labs/fount-mail-edge/internal/routing"
)

var nonceSeq atomic.Int64

func nextNonce() string { return "n" + strconv.FormatInt(nonceSeq.Add(1), 10) }

// genRequest signs a request the way a coordinator does: with Fount-Generation in
// the canonical string when gen isn't "".
func genRequest(t *testing.T, priv ed25519.PrivateKey, keyID, method, path string, body []byte, gen string) *http.Request {
	t.Helper()
	ts := time.Now()
	nonce := nextNonce()
	sum := sha256.Sum256(body)
	canonical := fmt.Sprintf("%s\n%s\n%s\n%d\n%s", method, strings.SplitN(path, "?", 2)[0], hex.EncodeToString(sum[:]), ts.Unix(), nonce)
	if gen != "" {
		canonical += "\n" + gen
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.Header.Set("Fount-Key-Id", keyID)
	req.Header.Set("Fount-Timestamp", strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set("Fount-Nonce", nonce)
	req.Header.Set("Fount-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(canonical))))
	if gen != "" {
		req.Header.Set("Fount-Generation", gen)
	}
	return req
}

type coordinatorKey struct {
	gen  uint64
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string // Fount-Key-Id
	cert string
}

type coordFixture struct {
	t         *testing.T
	rt        *routing.Store
	blobs     *memBlobs
	api       *API
	authority ed25519.PrivateKey
	opts      Options
}

func newCoordFixture(t *testing.T) *coordFixture {
	t.Helper()
	apub, apriv, _ := ed25519.GenerateKey(nil)
	rt, blobs := newRoutingStore(t, routing.WithCoordinatorAuthority(apub))
	f := &coordFixture{t: t, rt: rt, blobs: blobs, authority: apriv}
	f.opts = Options{
		Store:                newFakeMail(),
		Resolver:             NewKeyResolver(rt),
		Mutator:              rt,
		MailDomain:           "@fountbox.com",
		CoordinatorAuthority: apub,
	}
	f.api = New(f.opts)
	return f
}

// reboot is a new edge process on the same S3: routing loads from the object.
func (f *coordFixture) reboot() {
	f.t.Helper()
	rt, err := routing.New(context.Background(), f.blobs, []byte("test-routing-data-key"), []byte("test-mac-key"),
		routing.WithCoordinatorAuthority(f.opts.CoordinatorAuthority))
	if err != nil {
		f.t.Fatal(err)
	}
	f.rt = rt
	f.opts.Resolver, f.opts.Mutator = NewKeyResolver(rt), rt
	f.api = New(f.opts)
}

func (f *coordFixture) coordinator(gen uint64) coordinatorKey {
	f.t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	cert, err := generation.Sign(f.authority, generation.Cert{Generation: gen, Key: pub, IssuedAt: time.Now().Unix()})
	if err != nil {
		f.t.Fatal(err)
	}
	return coordinatorKey{gen: gen, priv: priv, pub: pub, id: hex.EncodeToString(pub), cert: cert}
}

func (f *coordFixture) serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, req)
	return rec
}

func (f *coordFixture) enroll(mb mbox, c coordinatorKey) *httptest.ResponseRecorder {
	body, _ := json.Marshal(certificateRequest{Certificate: c.cert})
	return f.serve(genRequest(f.t, mb.sign, mb.idHex, "PUT", "/coordinator", body, ""))
}

func (f *coordFixture) claim(c coordinatorKey) *httptest.ResponseRecorder {
	body, _ := json.Marshal(certificateRequest{Certificate: c.cert})
	return f.serve(genRequest(f.t, c.priv, c.id, "POST", "/coordinator/generation", body, ""))
}

func (f *coordFixture) list(mb mbox, gen string) *httptest.ResponseRecorder {
	return f.serve(genRequest(f.t, mb.sign, mb.idHex, "GET", "/mail", nil, gen))
}

func wantCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body)
	}
	if code == "" {
		return
	}
	var got struct{ Code string }
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Code != code {
		t.Fatalf("code %q, want %q: %s", got.Code, code, rec.Body)
	}
}

func TestEnrollFencesTheMailbox(t *testing.T) {
	f := newCoordFixture(t)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")
	other := createMbox(t, f.rt, "other@fountbox.com", "lic-2")
	c1 := f.coordinator(1)

	wantCode(t, f.list(mb, ""), http.StatusOK, "")
	wantCode(t, f.enroll(mb, c1), http.StatusOK, "")
	if !f.rt.Coordinated(mb.id) {
		t.Fatal("not enrolled")
	}
	// Enrolling again under the same generation is a no-op.
	wantCode(t, f.enroll(mb, c1), http.StatusOK, "")

	wantCode(t, f.list(mb, ""), http.StatusConflict, codeGenerationRequired)
	wantCode(t, f.list(mb, "1"), http.StatusOK, "")
	wantCode(t, f.list(mb, "2"), http.StatusConflict, codeUnknownGeneration)
	wantCode(t, f.list(mb, "x"), http.StatusUnauthorized, "")
	// A mailbox that isn't enrolled needs no generation.
	wantCode(t, f.list(other, ""), http.StatusOK, "")

	// The generation is covered by the signature: a header added afterwards
	// doesn't verify.
	req := genRequest(t, mb.sign, mb.idHex, "GET", "/mail", nil, "")
	req.Header.Set("Fount-Generation", "1")
	wantCode(t, f.serve(req), http.StatusUnauthorized, "")
}

// A newer generation, once it has spoken, refuses the old one on every enrolled
// mailbox and every coordinator route, and a reboot doesn't forget it.
func TestStaleGenerationRefused(t *testing.T) {
	f := newCoordFixture(t)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")
	c1, c2 := f.coordinator(1), f.coordinator(2)
	wantCode(t, f.enroll(mb, c1), http.StatusOK, "")

	wantCode(t, f.claim(c2), http.StatusOK, "")
	wantCode(t, f.list(mb, "1"), http.StatusConflict, codeStaleGeneration)
	wantCode(t, f.list(mb, "2"), http.StatusOK, "")
	wantCode(t, f.claim(c1), http.StatusConflict, codeStaleGeneration)
	wantCode(t, f.enroll(mb, c1), http.StatusConflict, codeStaleGeneration)
	// The same generation can't be claimed for another key.
	wantCode(t, f.claim(f.coordinator(2)), http.StatusConflict, codeGenerationConflict)

	f.reboot()
	wantCode(t, f.list(mb, "1"), http.StatusConflict, codeStaleGeneration)
	wantCode(t, f.claim(c1), http.StatusConflict, codeStaleGeneration)
	wantCode(t, f.list(mb, "2"), http.StatusOK, "")
	if gen, key, ok := f.rt.CurrentCoordinator(); !ok || gen != 2 || !key.Equal(c2.pub) {
		t.Fatalf("after reboot: %d %x %v", gen, key, ok)
	}

	// Enrolling under a newer generation moves the edge on too.
	c3 := f.coordinator(3)
	wantCode(t, f.enroll(mb, c3), http.StatusOK, "")
	wantCode(t, f.list(mb, "2"), http.StatusConflict, codeStaleGeneration)
}

func TestGenerationCertificateChecks(t *testing.T) {
	f := newCoordFixture(t)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")

	// A certificate from another authority.
	_, rogue, _ := ed25519.GenerateKey(nil)
	pub, priv, _ := ed25519.GenerateKey(nil)
	cert, _ := generation.Sign(rogue, generation.Cert{Generation: 9, Key: pub})
	forged := coordinatorKey{gen: 9, priv: priv, pub: pub, id: hex.EncodeToString(pub), cert: cert}
	wantCode(t, f.enroll(mb, forged), http.StatusForbidden, "")
	wantCode(t, f.claim(forged), http.StatusForbidden, "")

	// A real certificate claimed by a key it doesn't name.
	c := f.coordinator(1)
	stolen := c
	stolen.priv, _ = func() (ed25519.PrivateKey, error) { _, p, err := ed25519.GenerateKey(nil); return p, err }()
	stolen.id = hex.EncodeToString(stolen.priv.Public().(ed25519.PublicKey))
	wantCode(t, f.claim(stolen), http.StatusForbidden, "")

	// Enrollment is the mailbox's own call: another mailbox's key can't make it.
	other := createMbox(t, f.rt, "other@fountbox.com", "lic-2")
	body, _ := json.Marshal(certificateRequest{Certificate: c.cert})
	wantCode(t, f.serve(genRequest(t, other.sign, mb.idHex, "PUT", "/coordinator", body, "")), http.StatusUnauthorized, "")
	if f.rt.Coordinated(mb.id) {
		t.Fatal("enrolled by another mailbox's key")
	}
	if _, _, ok := f.rt.CurrentCoordinator(); ok {
		t.Fatal("a refused certificate moved the generation")
	}
}

// Without the authority key, the coordinator routes are stubs and nothing can be
// enrolled.
func TestCoordinatorRoutesOffWithoutAuthority(t *testing.T) {
	f := newCoordFixture(t)
	f.opts.CoordinatorAuthority = nil
	f.api = New(f.opts)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")
	wantCode(t, f.enroll(mb, f.coordinator(1)), http.StatusNotImplemented, "")
	wantCode(t, f.claim(f.coordinator(1)), http.StatusNotImplemented, "")
}

func (f *coordFixture) lapse(c coordinatorKey, mailboxHex string, body string) *httptest.ResponseRecorder {
	if body == "" {
		body = `{"mailbox_id":"` + mailboxHex + `","lapsed":true}`
	}
	return f.serve(genRequest(f.t, c.priv, c.id, "POST", "/coordinator/lapse", []byte(body), strconv.FormatUint(c.gen, 10)))
}

// The coordinator pauses an enrolled worker for lapse; only the current
// generation's key can, and GET /mail tells the broker.
func TestCoordinatorLapse(t *testing.T) {
	f := newCoordFixture(t)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")
	other := createMbox(t, f.rt, "other@fountbox.com", "lic-2")
	c1, c2 := f.coordinator(1), f.coordinator(2)

	// Not enrolled yet: refused.
	wantCode(t, f.claim(c1), http.StatusOK, "")
	wantCode(t, f.lapse(c1, mb.idHex, ""), http.StatusConflict, codeNotCoordinated)
	wantCode(t, f.enroll(mb, c1), http.StatusOK, "")

	rec := f.lapse(c1, mb.idHex, "")
	wantCode(t, rec, http.StatusOK, "")
	var out struct {
		MailboxID string `json:"mailbox_id"`
		Lapsed    bool   `json:"lapsed"`
		HoldUntil int64  `json:"hold_until"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.Lapsed || out.MailboxID != mb.idHex {
		t.Fatalf("body %s", rec.Body)
	}
	if l, _ := f.rt.Lapse(mb.id); !l {
		t.Fatal("not lapsed")
	}
	rec = f.list(mb, "1")
	wantCode(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"lapsed":true`) {
		t.Fatalf("GET /mail: %s", rec.Body)
	}

	// The worker's own key can't lift it.
	body := []byte(`{"mailbox_id":"` + mb.idHex + `","lapsed":false}`)
	wantCode(t, f.serve(genRequest(t, mb.sign, mb.idHex, "POST", "/coordinator/lapse", body, "1")), http.StatusUnauthorized, "")

	// A stale generation can't touch it.
	wantCode(t, f.claim(c2), http.StatusOK, "")
	wantCode(t, f.lapse(c1, mb.idHex, `{"mailbox_id":"`+mb.idHex+`","lapsed":false}`), http.StatusConflict, codeStaleGeneration)
	wantCode(t, f.lapse(c2, other.idHex, ""), http.StatusConflict, codeNotCoordinated)
	wantCode(t, f.lapse(c2, mb.idHex, `{"mailbox_id":"`+mb.idHex+`"}`), http.StatusBadRequest, "")
	wantCode(t, f.lapse(c2, mb.idHex, `{"mailbox_id":"zz","lapsed":false}`), http.StatusBadRequest, "")

	f.reboot()
	if l, _ := f.rt.Lapse(mb.id); !l {
		t.Fatal("lapse lost in reboot")
	}
	wantCode(t, f.lapse(c2, mb.idHex, `{"mailbox_id":"`+mb.idHex+`","lapsed":false}`), http.StatusOK, "")
	if l, _ := f.rt.Lapse(mb.id); l {
		t.Fatal("still lapsed")
	}
}

func rotateBody(t *testing.T, mailboxHex string, mailboxID []byte, signWith ed25519.PrivateKey, key ed25519.PublicKey) []byte {
	t.Helper()
	b, _ := json.Marshal(signingKeyRequest{
		MailboxID:  mailboxHex,
		SigningKey: base64.StdEncoding.EncodeToString(key),
		Proof:      base64.StdEncoding.EncodeToString(ed25519.Sign(signWith, SigningKeyProof(mailboxID, key))),
	})
	return b
}

// The coordinator rotates a worker's address signing key: the old key then gets
// 401 on /send, the new one sends. Only the current coordinator can, and the new
// key must prove it's held.
func TestCoordinatorRotatesSigningKey(t *testing.T) {
	f := newCoordFixture(t)
	sender := &fakeSender{}
	f.opts.Sender = sender
	f.api = New(f.opts)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")
	c1 := f.coordinator(1)
	wantCode(t, f.enroll(mb, c1), http.StatusOK, "")
	sendWith := func(priv ed25519.PrivateKey) *httptest.ResponseRecorder {
		return f.serve(genRequest(t, priv, mb.idHex, "POST", "/send", []byte(`{"message":"RnJvbTogYQ0KDQo="}`), "1"))
	}
	wantCode(t, sendWith(mb.sign), http.StatusOK, "")

	newPub, newPriv, _ := ed25519.GenerateKey(nil)
	rotate := func(signer coordinatorKey, body []byte) *httptest.ResponseRecorder {
		return f.serve(genRequest(t, signer.priv, signer.id, "POST", "/coordinator/signing-key", body, strconv.FormatUint(signer.gen, 10)))
	}

	// The proof must be the new key's.
	_, wrong, _ := ed25519.GenerateKey(nil)
	wantCode(t, rotate(c1, rotateBody(t, mb.idHex, mb.id, wrong, newPub)), http.StatusForbidden, "")
	// The old address key can't rotate itself away.
	wantCode(t, f.serve(genRequest(t, mb.sign, mb.idHex, "POST", "/coordinator/signing-key", rotateBody(t, mb.idHex, mb.id, newPriv, newPub), "1")), http.StatusUnauthorized, "")
	// Nor a stale generation.
	c2 := f.coordinator(2)
	wantCode(t, f.claim(c2), http.StatusOK, "")
	wantCode(t, rotate(c1, rotateBody(t, mb.idHex, mb.id, newPriv, newPub)), http.StatusConflict, codeStaleGeneration)
	// The same key isn't a rotation.
	same := mb.sign.Public().(ed25519.PublicKey)
	wantCode(t, rotate(c2, rotateBody(t, mb.idHex, mb.id, mb.sign, same)), http.StatusConflict, "")

	rec := rotate(c2, rotateBody(t, mb.idHex, mb.id, newPriv, newPub))
	wantCode(t, rec, http.StatusOK, "")
	sum := sha256.Sum256(newPub)
	if !strings.Contains(rec.Body.String(), hex.EncodeToString(sum[:])) {
		t.Fatalf("body %s", rec.Body)
	}
	sendWith = func(priv ed25519.PrivateKey) *httptest.ResponseRecorder {
		return f.serve(genRequest(t, priv, mb.idHex, "POST", "/send", []byte(`{"message":"RnJvbTogYQ0KDQo="}`), "2"))
	}
	sender.got = nil
	wantCode(t, sendWith(mb.sign), http.StatusUnauthorized, "")
	if sender.got != nil {
		t.Fatal("the old key sent")
	}
	wantCode(t, sendWith(newPriv), http.StatusOK, "")

	// And after a reboot.
	f.opts.Sender = sender
	f.reboot()
	wantCode(t, sendWith(mb.sign), http.StatusUnauthorized, "")
	wantCode(t, sendWith(newPriv), http.StatusOK, "")

	// A worker that isn't enrolled can't be rotated by the coordinator.
	other := createMbox(t, f.rt, "other@fountbox.com", "lic-2")
	wantCode(t, rotate(c2, rotateBody(t, other.idHex, other.id, newPriv, newPub)), http.StatusConflict, codeNotCoordinated)
}

func (f *coordFixture) changes(c coordinatorKey, body string) (*httptest.ResponseRecorder, changesResponse) {
	rec := f.serve(genRequest(f.t, c.priv, c.id, "POST", "/coordinator/changes", []byte(body), strconv.FormatUint(c.gen, 10)))
	var out changesResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

type changesResponse struct {
	Changes []changeEntry `json:"changes"`
	Cursor  string        `json:"cursor"`
	More    bool          `json:"more"`
	Reset   bool          `json:"reset"`
}

func TestCoordinatorChanges(t *testing.T) {
	f := newCoordFixture(t)
	c1 := f.coordinator(1)
	var mbs []mbox
	for _, a := range []string{"a@fountbox.com", "b@fountbox.com", "c@fountbox.com"} {
		mb := createMbox(t, f.rt, a, "lic-"+a)
		wantCode(t, f.enroll(mb, c1), http.StatusOK, "")
		mbs = append(mbs, mb)
	}
	loose := createMbox(t, f.rt, "loose@fountbox.com", "lic-x")

	rec, p := f.changes(c1, `{"limit":2}`)
	wantCode(t, rec, http.StatusOK, "")
	if !p.Reset || !p.More || len(p.Changes) != 2 {
		t.Fatalf("first page %s", rec.Body)
	}
	rec, p2 := f.changes(c1, `{"cursor":"`+p.Cursor+`","limit":2}`)
	if p2.Reset || p2.More || len(p2.Changes) != 1 {
		t.Fatalf("second page %s", rec.Body)
	}

	if _, err := f.rt.NextSequence(context.Background(), mbs[0].id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.rt.NextSequence(context.Background(), loose.id); err != nil {
		t.Fatal(err)
	}
	f.reboot()
	rec, p3 := f.changes(c1, `{"cursor":"`+p2.Cursor+`"}`)
	if len(p3.Changes) != 1 || p3.Changes[0].MailboxID != mbs[0].idHex || p3.Changes[0].Sequence != 1 {
		t.Fatalf("after mail %s", rec.Body)
	}

	// Only the current coordinator reads it, at its generation.
	wantCode(t, f.serve(genRequest(t, mbs[0].sign, mbs[0].idHex, "POST", "/coordinator/changes", []byte(`{}`), "1")), http.StatusUnauthorized, "")
	c2 := f.coordinator(2)
	wantCode(t, f.claim(c2), http.StatusOK, "")
	rec, _ = f.changes(c1, `{}`)
	wantCode(t, rec, http.StatusConflict, codeStaleGeneration)
	rec, _ = f.changes(c2, `{"cursor":"nope"}`)
	wantCode(t, rec, http.StatusBadRequest, "")
	rec, _ = f.changes(c2, `{"limit":5000}`)
	wantCode(t, rec, http.StatusBadRequest, "")
}

// A recorded coordinator whose certificate doesn't verify at load, here one an
// edge trusting another authority recorded, holds nothing: the mailbox stays
// enrolled and its device keys refused, every coordinator call answers
// unknown_generation, which sends the coordinator to present its certificate
// again, and then it runs as before (security review 2026-12-14, C1).
func TestUnverifiedCoordinatorMustPresentAgain(t *testing.T) {
	f := newCoordFixture(t)
	mb := createMbox(t, f.rt, "ap@fountbox.com", "lic-1")
	old := f.coordinator(1 << 40)
	wantCode(t, f.enroll(mb, old), http.StatusOK, "")

	apub, apriv, _ := ed25519.GenerateKey(nil)
	f.authority, f.opts.CoordinatorAuthority = apriv, apub
	f.reboot()
	if _, _, ok := f.rt.CurrentCoordinator(); ok {
		t.Fatal("unverified coordinator loaded")
	}
	wantCode(t, f.list(mb, "1099511627776"), http.StatusConflict, codeUnknownGeneration)
	rec, _ := f.changes(old, `{}`)
	wantCode(t, rec, http.StatusConflict, codeUnknownGeneration)

	c := f.coordinator(3)
	rec, _ = f.changes(c, `{}`)
	wantCode(t, rec, http.StatusConflict, codeUnknownGeneration)
	wantCode(t, f.claim(c), http.StatusOK, "")
	rec, _ = f.changes(c, `{}`)
	wantCode(t, rec, http.StatusOK, "")
	wantCode(t, f.list(mb, "3"), http.StatusOK, "")
	wantCode(t, f.claim(old), http.StatusForbidden, "")

	wantCode(t, f.claim(f.coordinator(4+routing.MaxGenerationStep)), http.StatusConflict, codeGenerationJump)
	wantCode(t, f.claim(f.coordinator(3+routing.MaxGenerationStep)), http.StatusOK, "")
}
