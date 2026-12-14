package s3

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/fount-labs/fount-mail-edge/internal/store"
)

// fakeBucket is an in-process S3 that checks every request carries a SigV4
// Authorization header and an x-amz-content-sha256, then serves Put/Get/List/
// Delete over an in-memory map. It paginates List at one key per page so the
// continuation-token path is exercised.
type fakeBucket struct {
	t    *testing.T
	objs map[string][]byte

	raced bool // answer writes with S3's 409 for a concurrent conditional write

	versions map[string][][]byte // a versioned bucket's history per key, oldest first
	pages    bool                // list versions as truncated
}

// listVersions lists every key under prefix newest version first, as S3 does.
func (f *fakeBucket) listVersions(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0"?><ListVersionsResult><IsTruncated>%t</IsTruncated>`, f.pages)
	for k, vs := range f.versions {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		for i := len(vs) - 1; i >= 0; i-- {
			fmt.Fprintf(&b, `<Version><Key>%s</Key><VersionId>v%d</VersionId><IsLatest>%t</IsLatest></Version>`, k, i, i == len(vs)-1)
		}
	}
	b.WriteString(`</ListVersionsResult>`)
	_, _ = io.WriteString(w, b.String())
}

func etag(b []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(b)) }

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		f.t.Errorf("missing SigV4 authorization on %s %s", r.Method, r.URL)
		http.Error(w, "unsigned", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Amz-Content-Sha256") == "" {
		f.t.Errorf("missing x-amz-content-sha256 on %s %s", r.Method, r.URL)
	}
	key := strings.TrimPrefix(r.URL.Path, "/")

	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "2" {
			f.list(w, r)
			return
		}
		if _, ok := r.URL.Query()["versions"]; ok {
			f.listVersions(w, r)
			return
		}
		if id := r.URL.Query().Get("versionId"); id != "" {
			var i int
			if _, err := fmt.Sscanf(id, "v%d", &i); err != nil || i >= len(f.versions[key]) {
				http.Error(w, "no such version", http.StatusNotFound)
				return
			}
			_, _ = w.Write(f.versions[key][i])
			return
		}
		b, ok := f.objs[key]
		if !ok {
			http.Error(w, "nope", http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", etag(b))
		_, _ = w.Write(b)
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		// S3 rejects uploads to an Object Lock bucket without this, and verifies it.
		sum := sha256.Sum256(b)
		if r.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
			http.Error(w, "bad checksum", http.StatusBadRequest)
			return
		}
		cur, exists := f.objs[key]
		if m := r.Header.Get("If-Match"); m != "" {
			if !exists {
				http.Error(w, "gone", http.StatusNotFound)
				return
			}
			if m != etag(cur) {
				http.Error(w, "changed", http.StatusPreconditionFailed)
				return
			}
		}
		if r.Header.Get("If-None-Match") == "*" && exists {
			http.Error(w, "exists", http.StatusPreconditionFailed)
			return
		}
		if f.raced {
			http.Error(w, "raced", http.StatusConflict)
			return
		}
		f.objs[key] = b
		w.Header().Set("ETag", etag(b))
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(f.objs, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "bad method", http.StatusMethodNotAllowed)
	}
}

func (f *fakeBucket) list(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	var keys []string
	for k := range f.objs {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	start := 0
	if tok := r.URL.Query().Get("continuation-token"); tok != "" {
		for i, k := range keys {
			if k == tok {
				start = i
				break
			}
		}
	}
	w.Header().Set("Content-Type", "application/xml")
	if start >= len(keys) {
		fmt.Fprint(w, `<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>`)
		return
	}
	k := keys[start]
	truncated := start+1 < len(keys)
	var next string
	if truncated {
		next = keys[start+1]
	}
	fmt.Fprintf(w, `<?xml version="1.0"?><ListBucketResult>`+
		`<IsTruncated>%t</IsTruncated>`+
		`<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-01-02T03:04:05Z</LastModified></Contents>`+
		`<NextContinuationToken>%s</NextContinuationToken>`+
		`</ListBucketResult>`, truncated, k, len(f.objs[k]), next)
}

func newTestClient(t *testing.T) (*Client, *fakeBucket) {
	t.Helper()
	fb := &fakeBucket{t: t, objs: map[string][]byte{}}
	srv := httptest.NewServer(fb)
	t.Cleanup(srv.Close)
	c, err := New(Config{
		Endpoint:        srv.URL,
		Region:          "us-east-1",
		AccessKeyID:     "AKID",
		SecretAccessKey: "secret",
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, fb
}

func TestPutGetDelete(t *testing.T) {
	c, _ := newTestClient(t)
	ctx := context.Background()
	key := "edge/mail/" + strings.Repeat("ab", 32) + "/" + strings.Repeat("cd", 16)

	if err := c.Put(ctx, key, []byte("hello")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := c.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("Get = %q", got)
	}
	if err := c.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := c.Get(ctx, key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get after delete err = %v, want ErrNotFound", err)
	}
}

func TestGetMissingIsNotFound(t *testing.T) {
	c, _ := newTestClient(t)
	if _, err := c.Get(context.Background(), "edge/routing/current"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestDeleteAbsentIsOK(t *testing.T) {
	c, _ := newTestClient(t)
	if err := c.Delete(context.Background(), "edge/mail/none"); err != nil {
		t.Fatalf("Delete absent: %v", err)
	}
}

func TestListPaginates(t *testing.T) {
	c, fb := newTestClient(t)
	ctx := context.Background()
	want := map[string]bool{}
	for i := 0; i < 5; i++ {
		k := fmt.Sprintf("edge/mail/box/%02d", i)
		fb.objs[k] = []byte{byte(i)}
		want[k] = true
	}
	fb.objs["edge/other/x"] = []byte("x") // excluded by prefix

	got, err := c.List(ctx, "edge/mail/box/")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("List returned %d keys, want %d: %v", len(got), len(want), got)
	}
	for _, o := range got {
		if !want[o.Key] {
			t.Fatalf("unexpected key %q", o.Key)
		}
		if o.Size != 1 { // each fixture object is a single byte
			t.Fatalf("key %q size = %d, want 1", o.Key, o.Size)
		}
		if o.Modified.IsZero() {
			t.Fatalf("key %q has no parsed LastModified", o.Key)
		}
	}
}

// New rejects an incomplete config rather than signing against a bad endpoint.
func TestPutIfMatch(t *testing.T) {
	c, fb := newTestClient(t)
	ctx := context.Background()
	const key = "edge/routing/current"

	first, err := c.PutIfMatch(ctx, key, []byte("one"), "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := c.PutIfMatch(ctx, key, []byte("x"), ""); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("create over an object: %v", err)
	}
	data, seen, err := c.GetVersioned(ctx, key)
	if err != nil || string(data) != "one" || seen != first {
		t.Fatalf("got %q etag %q, %v", data, seen, err)
	}
	second, err := c.PutIfMatch(ctx, key, []byte("two"), first)
	if err != nil || second == first {
		t.Fatalf("replace: %q, %v", second, err)
	}
	if _, err := c.PutIfMatch(ctx, key, []byte("x"), first); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale etag: %v", err)
	}
	if string(fb.objs[key]) != "two" {
		t.Fatalf("stored %q", fb.objs[key])
	}

	fb.raced = true
	if _, err := c.PutIfMatch(ctx, key, []byte("x"), second); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("409: %v", err)
	}
	fb.raced = false
	delete(fb.objs, key)
	if _, err := c.PutIfMatch(ctx, key, []byte("x"), second); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("object gone: %v", err)
	}
}

// S3 signs the condition, so a proxy can't drop it.
func TestConditionHeaderIsSigned(t *testing.T) {
	var signed string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed = r.Header.Get("Authorization")
		w.Header().Set("ETag", `"x"`)
	}))
	defer srv.Close()
	c, err := New(Config{Endpoint: srv.URL, Region: "us-east-1", AccessKeyID: "AKID", SecretAccessKey: "s", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutIfMatch(context.Background(), "k", []byte("d"), `"e"`); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signed, "if-match") {
		t.Fatalf("If-Match not in the signed headers: %s", signed)
	}
}

func TestNewValidates(t *testing.T) {
	for _, cfg := range []Config{
		{Region: "us-east-1", AccessKeyID: "a", SecretAccessKey: "b"},   // no endpoint
		{Endpoint: "https://x", AccessKeyID: "a", SecretAccessKey: "b"}, // no region
		{Endpoint: "https://x", Region: "us-east-1"},                    // no creds
		{Endpoint: "not-a-url", Region: "us-east-1", AccessKeyID: "a", SecretAccessKey: "b"},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) should have failed", cfg)
		}
	}
}

// FirstVersion reads the oldest version of a key: what the edge wrote to the boot
// log, not a later version put over it.
func TestFirstVersion(t *testing.T) {
	c, fb := newTestClient(t)
	ctx := context.Background()
	fb.versions = map[string][][]byte{
		"boots/ab":    {[]byte("original"), []byte("put over it")},
		"boots/abcd":  {[]byte("another key under the prefix")},
		"boots/other": {[]byte("x")},
	}
	got, err := c.FirstVersion(ctx, "boots/ab")
	if err != nil || string(got) != "original" {
		t.Fatalf("FirstVersion = %q, %v", got, err)
	}
	if _, err := c.FirstVersion(ctx, "boots/none"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	fb.pages = true
	if _, err := c.FirstVersion(ctx, "boots/ab"); err == nil {
		t.Fatal("a truncated listing picked a version")
	}
}

// A body past the bound is an error, not a truncated object.
func TestGetIsBounded(t *testing.T) {
	c, fb := newTestClient(t)
	c.maxGet = 8
	fb.objs["k"] = []byte("12345678")
	if got, err := c.Get(context.Background(), "k"); err != nil || string(got) != "12345678" {
		t.Fatalf("at the bound: %q, %v", got, err)
	}
	fb.objs["k"] = []byte("123456789")
	if _, err := c.Get(context.Background(), "k"); err == nil {
		t.Fatal("read past the bound")
	}
}
