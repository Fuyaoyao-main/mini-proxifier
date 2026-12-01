package sniff

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestPeekRealTLSClientHello(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         "generativelanguage.googleapis.com",
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
	}()

	wrapped, res := Peek(c2, time.Second)
	if res.Protocol != ProtoTLS || res.Host != "generativelanguage.googleapis.com" {
		t.Fatalf("got (%q, %q), want (TLS-SNI, generativelanguage.googleapis.com)", res.Protocol, res.Host)
	}

	// Verify replay starts with TLS handshake record 0x16 0x03.
	var hdr [2]byte
	if _, err := io.ReadFull(wrapped, hdr[:]); err != nil {
		t.Fatalf("replay read failed: %v", err)
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		t.Fatalf("replayed bytes = %x, want 1603", hdr)
	}
}

func TestParseHTTPHost(t *testing.T) {
	req := []byte("GET /v1/models HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:80\r\nUser-Agent: test\r\n\r\n")
	host, ok := ParseHTTPHost(req)
	if !ok || host != "daily-cloudcode-pa.googleapis.com" {
		t.Fatalf("got (%q, %v), want (daily-cloudcode-pa.googleapis.com, true)", host, ok)
	}
}

func TestPeekTimeoutFallback(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	_, res := Peek(c2, 30*time.Millisecond)
	if res.Host != "" || res.Protocol != ProtoUnknown {
		t.Fatalf("expected empty result on timeout, got %+v", res)
	}
}
