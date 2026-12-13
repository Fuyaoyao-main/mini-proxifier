package sniff

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestReviewSplitHTTPHost(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	first := "GET / HTTP/1.1\r\nHost: example"
	last := ".test\r\n\r\n"
	go func() {
		defer client.Close()
		_, _ = io.WriteString(client, first)
		_, _ = io.WriteString(client, last)
	}()
	stream, result := Peek(server, time.Second)
	got, err := io.ReadAll(stream)
	if err != nil || string(got) != first+last {
		t.Fatalf("replay mismatch, err=%v", err)
	}
	if result.Host != "example.test" {
		t.Errorf("Host=%q, want example.test (replay was byte-exact)", result.Host)
	}
}

func TestPeekHTTPAllSplitPoints(t *testing.T) {
	raw := "GET /path HTTP/1.1\r\nUser-Agent: test\r\nHost: api.example.test:8080\r\n\r\n"
	for split := 1; split < len(raw); split++ {
		client, server := net.Pipe()
		go func(s int) {
			defer client.Close()
			_, _ = io.WriteString(client, raw[:s])
			_, _ = io.WriteString(client, raw[s:])
		}(split)

		stream, res := Peek(server, time.Second)
		got, err := io.ReadAll(stream)
		_ = server.Close()
		if err != nil || string(got) != raw {
			t.Fatalf("split=%d: replay mismatch err=%v", split, err)
		}
		if res.Protocol != ProtoHTTP || res.Host != "api.example.test" {
			t.Fatalf("split=%d: got (%q, %q), want (HTTP-Host, api.example.test)", split, res.Protocol, res.Host)
		}
	}
}

func TestPeekTLSRecordHeaderAllSplitPoints(t *testing.T) {
	host := "sni.example.test"
	rec := buildMinimalTLSClientHello(host)
	// Test every split point through the record header and handshake header (1..40 bytes).
	for split := 1; split <= 40 && split < len(rec); split++ {
		client, server := net.Pipe()
		go func(s int) {
			defer client.Close()
			_, _ = client.Write(rec[:s])
			_, _ = client.Write(rec[s:])
		}(split)

		stream, res := Peek(server, time.Second)
		got, err := io.ReadAll(stream)
		_ = server.Close()
		if err != nil || !bytes.Equal(got, rec) {
			t.Fatalf("split=%d: replay mismatch err=%v", split, err)
		}
		if res.Protocol != ProtoTLS || res.Host != host {
			t.Fatalf("split=%d: got (%q, %q), want (TLS-SNI, %s)", split, res.Protocol, res.Host, host)
		}
	}
}

func TestRejectCRLFInSNI(t *testing.T) {
	bad := buildMinimalTLSClientHello("evil.test\r\nX-Injected: 1")
	if host, ok := ParseTLSSNI(bad); ok {
		t.Fatalf("accepted malicious SNI with CRLF: %q", host)
	}
}

func buildMinimalTLSClientHello(host string) []byte {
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

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, 0x1301)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extSNI)))
	body = append(body, extSNI...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}
