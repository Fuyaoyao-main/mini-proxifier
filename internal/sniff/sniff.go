package sniff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

type Protocol string

const (
	ProtoUnknown Protocol = ""
	ProtoTLS     Protocol = "TLS-SNI"
	ProtoHTTP    Protocol = "HTTP-Host"
)

type Result struct {
	Host     string
	Protocol Protocol
}

// PrefixConn replays already-peeked bytes before reading from the underlying net.Conn.
type PrefixConn struct {
	net.Conn
	prefix []byte
}

func (c *PrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *PrefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

const maxSniffBytes = 8192

// Peek peeks the initial client payload within timeout, attempts to extract TLS SNI or HTTP Host,
// and returns a wrapped net.Conn that transparently replays the peeked bytes.
func Peek(conn net.Conn, timeout time.Duration) (net.Conn, Result) {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, maxSniffBytes)
	n, err := conn.Read(buf)

	if n == 0 {
		_ = conn.SetReadDeadline(time.Time{})
		// Server-speaks-first protocol or idle connection; fall back to raw IP.
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return conn, Result{}
			}
		}
		return conn, Result{}
	}

	total := n
	if host, ok := ParseTLSSNI(buf[:total]); ok {
		_ = conn.SetReadDeadline(time.Time{})
		return &PrefixConn{Conn: conn, prefix: buf[:total]}, Result{Host: host, Protocol: ProtoTLS}
	}

	// Modern Chrome TLS 1.3 post-quantum (X25519MLKEM768) ClientHello records are ~1.8-2.5KB
	// and span multiple TCP segments, often placing the SNI extension in the second segment.
	// When the first read holds an incomplete TLS handshake record, keep reading until SNI
	// is extracted or the complete record arrives (bounded by maxSniffBytes and deadline).
	if total >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
		wantLen := 5 + int(binary.BigEndian.Uint16(buf[3:5]))
		if wantLen > maxSniffBytes {
			wantLen = maxSniffBytes
		}
		for total < wantLen && err == nil && time.Now().Before(deadline) {
			m, rerr := conn.Read(buf[total:wantLen])
			if m > 0 {
				total += m
				if host, ok := ParseTLSSNI(buf[:total]); ok {
					_ = conn.SetReadDeadline(time.Time{})
					return &PrefixConn{Conn: conn, prefix: buf[:total]}, Result{Host: host, Protocol: ProtoTLS}
				}
			}
			err = rerr
		}
	}

	_ = conn.SetReadDeadline(time.Time{})
	peeked := buf[:total]
	wrapped := &PrefixConn{Conn: conn, prefix: peeked}

	if host, ok := ParseTLSSNI(peeked); ok {
		return wrapped, Result{Host: host, Protocol: ProtoTLS}
	}
	if host, ok := ParseHTTPHost(peeked); ok {
		return wrapped, Result{Host: host, Protocol: ProtoHTTP}
	}
	return wrapped, Result{}
}

// ParseTLSSNI extracts the SNI hostname from a TLS ClientHello record.
func ParseTLSSNI(data []byte) (string, bool) {
	// TLS Record Header: ContentType(1)=0x16, Version(2)=0x03xx, Length(2)
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return "", false
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	end := 5 + recordLen
	if end > len(data) {
		end = len(data)
	}
	p := data[5:end]

	// Handshake Header: Type(1)=0x01 (ClientHello), Length(3)
	if len(p) < 4 || p[0] != 0x01 {
		return "", false
	}
	hsLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	p = p[4:]
	if hsLen < len(p) {
		p = p[:hsLen]
	}

	// ClientVersion(2) + Random(32)
	if len(p) < 34 {
		return "", false
	}
	p = p[34:]

	// SessionID: Len(1) + bytes
	if len(p) < 1 {
		return "", false
	}
	sidLen := int(p[0])
	if len(p) < 1+sidLen {
		return "", false
	}
	p = p[1+sidLen:]

	// CipherSuites: Len(2) + bytes
	if len(p) < 2 {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(p[0:2]))
	if len(p) < 2+csLen {
		return "", false
	}
	p = p[2+csLen:]

	// CompressionMethods: Len(1) + bytes
	if len(p) < 1 {
		return "", false
	}
	compLen := int(p[0])
	if len(p) < 1+compLen {
		return "", false
	}
	p = p[1+compLen:]

	// Extensions: TotalLen(2)
	if len(p) < 2 {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(p[0:2]))
	p = p[2:]
	if extTotal < len(p) {
		p = p[:extTotal]
	}

	for len(p) >= 4 {
		extType := binary.BigEndian.Uint16(p[0:2])
		extLen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if extLen > len(p) {
			break
		}
		if extType == 0x0000 { // server_name
			ext := p[:extLen]
			if len(ext) < 2 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			ext = ext[2:]
			if listLen < len(ext) {
				ext = ext[:listLen]
			}
			for len(ext) >= 3 {
				nameType := ext[0]
				nameLen := int(binary.BigEndian.Uint16(ext[1:3]))
				ext = ext[3:]
				if nameLen > len(ext) {
					return "", false
				}
				if nameType == 0x00 { // host_name
					host := strings.TrimSpace(string(ext[:nameLen]))
					if host != "" && net.ParseIP(host) == nil {
						return host, true
					}
					return "", false
				}
				ext = ext[nameLen:]
			}
			return "", false
		}
		p = p[extLen:]
	}
	return "", false
}

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
}

// ParseHTTPHost extracts the Host header (without port) from a plaintext HTTP/1.x request.
func ParseHTTPHost(data []byte) (string, bool) {
	matched := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			matched = true
			break
		}
	}
	if !matched {
		return "", false
	}

	lines := bytes.Split(data, []byte("\n"))
	for i := 1; i < len(lines); i++ {
		line := strings.TrimRight(string(lines[i]), "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:colon]), "Host") {
			raw := strings.TrimSpace(line[colon+1:])
			if raw == "" {
				return "", false
			}
			host := raw
			if h, _, err := net.SplitHostPort(raw); err == nil {
				host = h
			}
			host = strings.Trim(host, "[]")
			if host != "" && net.ParseIP(host) == nil {
				return host, true
			}
			return "", false
		}
	}
	return "", false
}

// Ensure io.Reader compatibility check at compile time.
var _ io.Reader = (*PrefixConn)(nil)
