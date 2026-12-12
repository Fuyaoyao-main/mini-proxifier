package sniff

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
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

func TestPeekSplitPostQuantumTLSClientHello(t *testing.T) {
	// Construct a ~2000-byte TLS ClientHello with a large 1600-byte padding extension BEFORE SNI,
	// simulating Chrome's X25519MLKEM768 ClientHello split across two TCP MSS segments.
	host := "translate.googleapis.com"
	var extPad []byte
	extPad = binary.BigEndian.AppendUint16(extPad, 0x0015) // padding
	extPad = binary.BigEndian.AppendUint16(extPad, 1600)
	extPad = append(extPad, make([]byte, 1600)...)

	var sniEntry []byte
	sniEntry = append(sniEntry, 0x00)
	sniEntry = binary.BigEndian.AppendUint16(sniEntry, uint16(len(host)))
	sniEntry = append(sniEntry, []byte(host)...)
	var sniList []byte
	sniList = binary.BigEndian.AppendUint16(sniList, uint16(len(sniEntry)))
	sniList = append(sniList, sniEntry...)
	var extSNI []byte
	extSNI = binary.BigEndian.AppendUint16(extSNI, 0x0000)
	extSNI = binary.BigEndian.AppendUint16(extSNI, uint16(len(sniList)))
	extSNI = append(extSNI, sniList...)

	exts := append(extPad, extSNI...)
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // sid len
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, 0x1301)
	body = append(body, 0x01, 0x00) // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// Segment 1 (1440 bytes) contains NO SNI; Segment 2 contains SNI.
		_, _ = c1.Write(rec[:1440])
		time.Sleep(10 * time.Millisecond)
		_, _ = c1.Write(rec[1440:])
	}()

	wrapped, res := Peek(c2, 500*time.Millisecond)
	if res.Protocol != ProtoTLS || res.Host != host {
		t.Fatalf("got (%q, %q), want (TLS-SNI, %s)", res.Protocol, res.Host, host)
	}

	// Verify all bytes replay cleanly without loss or duplication.
	replayed := make([]byte, len(rec))
	if _, err := io.ReadFull(wrapped, replayed); err != nil {
		t.Fatalf("replay read failed: %v", err)
	}
	if !bytes.Equal(replayed, rec) {
		t.Fatal("replayed TLS ClientHello does not match original bytes")
	}
}
