package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/upstream"
)

const (
	// maxSafeUDPDNSPayload keeps synthetic UDP replies well inside a single Ethernet frame (IPv6+UDP = 48B).
	// Responses exceeding this limit are returned with TC=1 so the client retries over TCP:53 (also proxied).
	maxSafeUDPDNSPayload = 1400
)

// DNSQueryMeta holds minimal metadata extracted from a DNS query packet.
type DNSQueryMeta struct {
	TxID  uint16
	QName string
	QType uint16
}

// ParseDNSQueryMeta safely parses the header and first question of a DNS query message.
func ParseDNSQueryMeta(payload []byte) (DNSQueryMeta, bool) {
	if len(payload) < 12 {
		return DNSQueryMeta{}, false
	}
	flags := binary.BigEndian.Uint16(payload[2:4])
	if (flags & 0x8000) != 0 {
		// QR=1 means response, not query.
		return DNSQueryMeta{}, false
	}
	qdCount := binary.BigEndian.Uint16(payload[4:6])
	if qdCount == 0 {
		return DNSQueryMeta{}, false
	}

	txID := binary.BigEndian.Uint16(payload[0:2])
	name, nextOff, ok := parseDNSName(payload, 12)
	if !ok || nextOff+4 > len(payload) {
		return DNSQueryMeta{}, false
	}
	qtype := binary.BigEndian.Uint16(payload[nextOff : nextOff+2])
	return DNSQueryMeta{
		TxID:  txID,
		QName: name,
		QType: qtype,
	}, true
}

func parseDNSName(msg []byte, offset int) (string, int, bool) {
	var labels []string
	cur := offset
	nextAfter := -1
	visited := 0

	for cur < len(msg) {
		visited++
		if visited > 128 {
			return "", 0, false
		}
		l := int(msg[cur])
		if l == 0 {
			if nextAfter == -1 {
				nextAfter = cur + 1
			}
			return strings.Join(labels, "."), nextAfter, true
		}
		if (l & 0xC0) == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", 0, false
			}
			if nextAfter == -1 {
				nextAfter = cur + 2
			}
			cur = ptr
			continue
		}
		if (l & 0xC0) != 0 {
			return "", 0, false
		}
		cur++
		if cur+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[cur:cur+l]))
		cur += l
	}
	return "", 0, false
}

// DNSQTypeString returns a human-readable DNS RR type label.
func DNSQTypeString(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

// QueryDNSOverTCP executes a single RFC 1035 DNS-over-TCP exchange over a dialed connection.
func QueryDNSOverTCP(
	ctx context.Context,
	dial func(ctx context.Context) (net.Conn, error),
	query []byte,
	timeout time.Duration,
) ([]byte, error) {
	if len(query) < 12 || len(query) > 0xFFFF {
		return nil, fmt.Errorf("invalid dns query length %d", len(query))
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dial(qctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	stopCancel := context.AfterFunc(qctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	if dl, ok := qctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	req := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(req[0:2], uint16(len(query)))
	copy(req[2:], query)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("write tcp dns query: %w", err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read tcp dns length: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, fmt.Errorf("short tcp dns response (%d bytes)", respLen)
	}

	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("read tcp dns body: %w", err)
	}
	if resp[0] != query[0] || resp[1] != query[1] {
		return nil, fmt.Errorf("dns txid mismatch")
	}
	return resp, nil
}

// DoHClientPool maintains reusable HTTP/2-capable clients per upstream proxy so DoH
// queries reuse persistent TLS tunnels on port 443 (bypassing upstream port-53 hijacking).
type DoHClientPool struct {
	mu      sync.Mutex
	clients map[string]*http.Client
}

func NewDoHClientPool() *DoHClientPool {
	return &DoHClientPool{
		clients: make(map[string]*http.Client, 4),
	}
}

func (p *DoHClientPool) ClientFor(proxyCfg config.ProxyConfig) *http.Client {
	key := fmt.Sprintf("%s|%s|%s|%s", proxyCfg.Type, proxyCfg.Address, proxyCfg.Username, proxyCfg.Password)
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[key]; ok {
		return c
	}
	pc := proxyCfg
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			portNum, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil || portNum == 0 {
				return nil, fmt.Errorf("invalid doh dial port %q", portStr)
			}
			return upstream.DialContext(ctx, pc, host, uint16(portNum), 5*time.Second)
		},
	}
	client := &http.Client{Transport: tr}
	p.clients[key] = client
	return client
}

func (p *DoHClientPool) CloseAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	clients := make([]*http.Client, 0, len(p.clients))
	for _, c := range p.clients {
		clients = append(clients, c)
	}
	clear(p.clients)
	p.mu.Unlock()
	for _, c := range clients {
		c.CloseIdleConnections()
	}
}

// QueryDNSOverDoH executes a single RFC 8484 DNS-over-HTTPS exchange (POST application/dns-message).
func QueryDNSOverDoH(
	ctx context.Context,
	client *http.Client,
	dohURL string,
	query []byte,
	timeout time.Duration,
) ([]byte, error) {
	if len(query) < 12 || len(query) > 0xFFFF {
		return nil, fmt.Errorf("invalid dns query length %d", len(query))
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(qctx, http.MethodPost, dohURL, bytes.NewReader(query))
	if err != nil {
		return nil, fmt.Errorf("build doh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh http status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("read doh body: %w", err)
	}
	if len(body) < 12 {
		return nil, fmt.Errorf("short doh response (%d bytes)", len(body))
	}
	// Some DoH servers echo TxID=0 if requested; ensure TxID matches original query.
	binary.BigEndian.PutUint16(body[0:2], binary.BigEndian.Uint16(query[0:2]))
	return body, nil
}

// buildTruncatedDNSReply crafts a minimal valid TC=1 response from a large DNS response
// so the client transparently retries over TCP:53.
func buildTruncatedDNSReply(resp []byte) []byte {
	if len(resp) < 12 {
		return resp
	}
	end := 12
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	if qdCount > 0 {
		if _, nextOff, ok := parseDNSName(resp, 12); ok && nextOff+4 <= len(resp) {
			end = nextOff + 4
		}
	}
	out := make([]byte, end)
	copy(out, resp[:end])
	// Set QR=1 (0x80) and TC=1 (0x02), keep original opcode/RD/RCODE, zero AN/NS/AR counts.
	out[2] |= 0x82
	if end == 12 {
		binary.BigEndian.PutUint16(out[4:6], 0)
	} else {
		binary.BigEndian.PutUint16(out[4:6], 1)
	}
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

// BuildUDPReplyPacket constructs an IPv4 or IPv6 UDP response packet swapping source and destination
// from req so it can be injected inbound to the originating local socket.
// Checksums are left zeroed for WinDivertHelperCalcChecksums.
func BuildUDPReplyPacket(req UDPPacketInfo, payload []byte) ([]byte, error) {
	if len(payload) > maxSafeUDPDNSPayload {
		payload = buildTruncatedDNSReply(payload)
	}
	udpLen := 8 + len(payload)
	if udpLen > 0xFFFF {
		return nil, fmt.Errorf("udp payload too large (%d bytes)", len(payload))
	}

	if !req.IsIPv6 {
		src4 := req.DstIP.Unmap()
		dst4 := req.SrcIP.Unmap()
		if !src4.Is4() || !dst4.Is4() {
			return nil, fmt.Errorf("invalid ipv4 addresses for udp reply")
		}
		totalLen := 20 + udpLen
		pkt := make([]byte, totalLen)
		pkt[0] = 0x45 // Version=4, IHL=5
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
		pkt[6] = 0x40 // DF
		pkt[8] = 64   // TTL
		pkt[9] = ipProtoUDP
		s4 := src4.As4()
		d4 := dst4.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])

		binary.BigEndian.PutUint16(pkt[20:22], req.DstPort)
		binary.BigEndian.PutUint16(pkt[22:24], req.SrcPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
		copy(pkt[28:], payload)
		return pkt, nil
	}

	src6 := req.DstIP.Unmap()
	dst6 := req.SrcIP.Unmap()
	if !src6.Is6() || !dst6.Is6() {
		return nil, fmt.Errorf("invalid ipv6 addresses for udp reply")
	}
	pkt := make([]byte, 40+udpLen)
	pkt[0] = 0x60 // Version=6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = ipProtoUDP
	pkt[7] = 64 // Hop Limit
	s6 := src6.As16()
	d6 := dst6.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])

	binary.BigEndian.PutUint16(pkt[40:42], req.DstPort)
	binary.BigEndian.PutUint16(pkt[42:44], req.SrcPort)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(udpLen))
	copy(pkt[48:], payload)
	return pkt, nil
}
