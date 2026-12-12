package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func buildTestDNSQuery(txID uint16, host string, qtype uint16) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf = append(buf, tail[:]...)
	return buf
}

func TestParseDNSQueryMeta(t *testing.T) {
	q := buildTestDNSQuery(0xABCD, "test-1.d.ip.net.coffee", 1)
	meta, ok := ParseDNSQueryMeta(q)
	if !ok {
		t.Fatal("expected ParseDNSQueryMeta to succeed")
	}
	if meta.TxID != 0xABCD || meta.QName != "test-1.d.ip.net.coffee" || meta.QType != 1 {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	if DNSQTypeString(meta.QType) != "A" || DNSQTypeString(28) != "AAAA" || DNSQTypeString(65) != "HTTPS" {
		t.Fatalf("unexpected QType labels")
	}

	// Response packet (QR=1) must not be treated as a query.
	resp := append([]byte(nil), q...)
	resp[2] |= 0x80
	if _, ok := ParseDNSQueryMeta(resp); ok {
		t.Fatal("DNS response unexpectedly parsed as query")
	}

	// Truncated packet must fail safely.
	if _, ok := ParseDNSQueryMeta(q[:10]); ok {
		t.Fatal("truncated packet unexpectedly parsed")
	}
}

func TestBuildUDPReplyPacketIPv4AndIPv6(t *testing.T) {
	q := buildTestDNSQuery(0x1234, "example.com", 1)
	resp := append([]byte(nil), q...)
	resp[2] |= 0x80

	req4 := UDPPacketInfo{
		IsIPv6:  false,
		SrcIP:   netip.MustParseAddr("100.87.205.233"),
		DstIP:   netip.MustParseAddr("218.104.128.106"),
		SrcPort: 54321,
		DstPort: 53,
	}
	pkt4, err := BuildUDPReplyPacket(req4, resp)
	if err != nil {
		t.Fatalf("BuildUDPReplyPacket IPv4 failed: %v", err)
	}
	parsed4, ok := ParseUDPPacket(pkt4)
	if !ok || parsed4.IsIPv6 {
		t.Fatalf("failed to parse synthetic IPv4 UDP reply: %+v ok=%v", parsed4, ok)
	}
	if parsed4.SrcIP != req4.DstIP || parsed4.DstIP != req4.SrcIP || parsed4.SrcPort != 53 || parsed4.DstPort != 54321 {
		t.Fatalf("IPv4 UDP reply endpoints mismatch: %+v", parsed4)
	}
	if !bytes.Equal(pkt4[parsed4.PayloadOff:parsed4.PayloadOff+parsed4.PayloadLen], resp) {
		t.Fatal("IPv4 UDP reply payload mismatch")
	}

	req6 := UDPPacketInfo{
		IsIPv6:  true,
		SrcIP:   netip.MustParseAddr("2408:8248:2481:1ee1::1234"),
		DstIP:   netip.MustParseAddr("2408:8899::8"),
		SrcPort: 60123,
		DstPort: 53,
	}
	pkt6, err := BuildUDPReplyPacket(req6, resp)
	if err != nil {
		t.Fatalf("BuildUDPReplyPacket IPv6 failed: %v", err)
	}
	parsed6, ok := ParseUDPPacket(pkt6)
	if !ok || !parsed6.IsIPv6 {
		t.Fatalf("failed to parse synthetic IPv6 UDP reply: %+v ok=%v", parsed6, ok)
	}
	if parsed6.SrcIP != req6.DstIP || parsed6.DstIP != req6.SrcIP || parsed6.SrcPort != 53 || parsed6.DstPort != 60123 {
		t.Fatalf("IPv6 UDP reply endpoints mismatch: %+v", parsed6)
	}
	if !bytes.Equal(pkt6[parsed6.PayloadOff:parsed6.PayloadOff+parsed6.PayloadLen], resp) {
		t.Fatal("IPv6 UDP reply payload mismatch")
	}

	// Oversized response must be truncated with TC=1 so client retries over TCP:53.
	huge := make([]byte, maxSafeUDPDNSPayload+200)
	copy(huge, resp)
	pktTrunc, err := BuildUDPReplyPacket(req4, huge)
	if err != nil {
		t.Fatalf("BuildUDPReplyPacket oversized failed: %v", err)
	}
	parsedTrunc, ok := ParseUDPPacket(pktTrunc)
	if !ok || parsedTrunc.PayloadLen > maxSafeUDPDNSPayload {
		t.Fatalf("expected truncated UDP payload, got len=%d", parsedTrunc.PayloadLen)
	}
	truncPayload := pktTrunc[parsedTrunc.PayloadOff : parsedTrunc.PayloadOff+parsedTrunc.PayloadLen]
	if truncPayload[2]&0x82 != 0x82 {
		t.Fatalf("expected QR=1 and TC=1 flags, got 0x%02x", truncPayload[2])
	}
}

func TestQueryDNSOverTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock tcp dns: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(lb[:])
		req := make([]byte, n)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		// Build minimal response echoing TxID + QR=1
		resp := append([]byte(nil), req...)
		resp[2] |= 0x80
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
		copy(out[2:], resp)
		_, _ = c.Write(out)
	}()

	q := buildTestDNSQuery(0x55AA, "cloudflare.com", 28)
	resp, err := QueryDNSOverTCP(
		context.Background(),
		func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
		q,
		2*time.Second,
	)
	if err != nil {
		t.Fatalf("QueryDNSOverTCP failed: %v", err)
	}
	if len(resp) != len(q) || binary.BigEndian.Uint16(resp[0:2]) != 0x55AA || (resp[2]&0x80) == 0 {
		t.Fatalf("unexpected TCP DNS response: %x", resp)
	}
}

func TestDNSCacheHitTxIDRewriteAndErrors(t *testing.T) {
	cache := NewDNSCache()
	q := buildTestDNSQuery(0x1111, "gemini.google.com", 1)

	// Build minimal NOERROR response with 1 A answer (TTL = 30s)
	resp := append([]byte(nil), q...)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[6:8], 1)
	// Answer: pointer to name at 0x0C, TYPE=A(1), CLASS=IN(1), TTL=30, RDLEN=4, RDATA=142.250.1.1
	ans := []byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1E, 0x00, 0x04, 142, 250, 1, 1}
	resp = append(resp, ans...)

	cache.Put("nano", "GEMINI.GOOGLE.COM.", 1, resp)
	got, ok := cache.Get("nano", "gemini.google.com", 1, 0x9999)
	if !ok {
		t.Fatal("expected DNS cache hit")
	}
	if binary.BigEndian.Uint16(got[0:2]) != 0x9999 {
		t.Fatalf("expected rewritten TxID 0x9999, got 0x%04x", binary.BigEndian.Uint16(got[0:2]))
	}

	// SERVFAIL must not be cached
	servfail := append([]byte(nil), q...)
	servfail[2] = 0x81
	servfail[3] = 0x82 // RCODE=2 (SERVFAIL)
	cache.Put("nano", "broken.example", 1, servfail)
	if _, ok := cache.Get("nano", "broken.example", 1, 0x2222); ok {
		t.Fatal("SERVFAIL response should not be cached")
	}
}

func TestQueryDNSOverDoH(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		q, err := io.ReadAll(r.Body)
		if err != nil || len(q) < 12 {
			http.Error(w, "short query", http.StatusBadRequest)
			return
		}
		resp := append([]byte(nil), q...)
		resp[0], resp[1] = 0, 0 // Simulate DoH server zeroing TxID
		resp[2] |= 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	q := buildTestDNSQuery(0x7788, "o-o.myaddr.l.google.com", 16)
	resp, err := QueryDNSOverDoH(context.Background(), srv.Client(), srv.URL, q, 2*time.Second)
	if err != nil {
		t.Fatalf("QueryDNSOverDoH failed: %v", err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x7788 || (resp[2]&0x80) == 0 {
		t.Fatalf("unexpected DoH response: %x", resp)
	}
}
