package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fount-labs/fount-mail-edge/internal/link"
	"github.com/fount-labs/fount-mail-edge/internal/smtp"
)

type fixedCert struct{ c *tls.Certificate }

func (f fixedCert) Current() (*tls.Certificate, bool) { return f.c, true }

// A refused plaintext MAIL on mail-front reaches core, which serves
// /operator/status.
func TestFrontPushesTLSEventsToCore(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mx1.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	ls := link.NewServer([]string{"mx1.example"}, "", 1<<20, nil)
	srv := httptest.NewServer(ls)
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := smtp.NewTLSEventLog()
	smtpSrv := smtp.New(smtp.Options{Hostname: "mx1.example", Domain: "example", Certs: fixedCert{&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}, MaxBytes: 1024, TLSEvents: events})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = smtpSrv.Serve(ctx, ln) }()
	go pushTLSEvents(ctx, &link.Client{Base: srv.URL}, events, tlsEventTiming{settle: time.Millisecond, retry: 10 * time.Millisecond, refresh: time.Hour})

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	fmt.Fprint(conn, "PROXY TCP4 198.51.100.7 203.0.113.1 40000 25\r\nEHLO sender.example\r\nMAIL FROM:<a@b.example>\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "530") {
			break
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		got := ls.TLSEvents()
		if len(got) == 1 && got[0].Kind == smtp.TLSPlaintextRefused && got[0].HELO == "sender.example" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("core holds %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
