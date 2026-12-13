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

type parseStatus uint8

const (
	parseInvalid parseStatus = iota
	parseNeedMore
	parseComplete
)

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

// Peek peeks the initial client payload within timeout, incrementally reading until TLS SNI
// or HTTP Host is confirmed, deemed impossible, or maxSniffBytes/timeout is reached.
// All peeked bytes are replayed losslessly through the returned net.Conn.
func Peek(conn net.Conn, timeout time.Duration) (net.Conn, Result) {
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)

	buf := make([]byte, maxSniffBytes)
	total := 0

	for total < maxSniffBytes && time.Now().Before(deadline) {
		n, err := conn.Read(buf[total:maxSniffBytes])
		if n > 0 {
			total += n
			peeked := buf[:total]

			tlsHost, tlsSt := parseTLSSNIState(peeked)
			if tlsSt == parseComplete {
				_ = conn.SetReadDeadline(time.Time{})
				return &PrefixConn{Conn: conn, prefix: peeked}, Result{Host: tlsHost, Protocol: ProtoTLS}
			}

			httpHost, httpSt := parseHTTPHostState(peeked)
			if httpSt == parseComplete {
				_ = conn.SetReadDeadline(time.Time{})
				return &PrefixConn{Conn: conn, prefix: peeked}, Result{Host: httpHost, Protocol: ProtoHTTP}
			}

			if tlsSt == parseInvalid && httpSt == parseInvalid {
				break
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			break
		}
	}

	_ = conn.SetReadDeadline(time.Time{})
	if total == 0 {
		return conn, Result{}
	}
	return &PrefixConn{Conn: conn, prefix: buf[:total]}, Result{}
}

// ParseTLSSNI extracts a validated SNI hostname from a TLS ClientHello record.
func ParseTLSSNI(data []byte) (string, bool) {
	host, st := parseTLSSNIState(data)
	return host, st == parseComplete
}

func parseTLSSNIState(data []byte) (string, parseStatus) {
	if len(data) == 0 {
		return "", parseNeedMore
	}
	// TLS Record Header: ContentType(1)=0x16, Version(2)=0x03xx, Length(2)
	if data[0] != 0x16 {
		return "", parseInvalid
	}
	if len(data) < 2 {
		return "", parseNeedMore
	}
	if data[1] != 0x03 {
		return "", parseInvalid
	}
	if len(data) < 5 {
		return "", parseNeedMore
	}

	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recordLen == 0 {
		return "", parseInvalid
	}
	end := 5 + recordLen
	haveFullRecord := len(data) >= end
	if !haveFullRecord {
		end = len(data)
	}
	p := data[5:end]

	needOrInvalid := func() parseStatus {
		if !haveFullRecord {
			return parseNeedMore
		}
		return parseInvalid
	}

	// Handshake Header: Type(1)=0x01 (ClientHello), Length(3)
	if len(p) < 1 {
		return "", needOrInvalid()
	}
	if p[0] != 0x01 {
		return "", parseInvalid
	}
	if len(p) < 4 {
		return "", needOrInvalid()
	}
	hsLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	p = p[4:]
	haveFullHandshake := len(p) >= hsLen
	if hsLen < len(p) {
		p = p[:hsLen]
	}
	needMore := func() parseStatus {
		if !haveFullRecord || !haveFullHandshake {
			return parseNeedMore
		}
		return parseInvalid
	}

	// ClientVersion(2) + Random(32)
	if len(p) < 34 {
		return "", needMore()
	}
	p = p[34:]

	// SessionID: Len(1) + bytes
	if len(p) < 1 {
		return "", needMore()
	}
	sidLen := int(p[0])
	if len(p) < 1+sidLen {
		return "", needMore()
	}
	p = p[1+sidLen:]

	// CipherSuites: Len(2) + bytes
	if len(p) < 2 {
		return "", needMore()
	}
	csLen := int(binary.BigEndian.Uint16(p[0:2]))
	if len(p) < 2+csLen {
		return "", needMore()
	}
	p = p[2+csLen:]

	// CompressionMethods: Len(1) + bytes
	if len(p) < 1 {
		return "", needMore()
	}
	compLen := int(p[0])
	if len(p) < 1+compLen {
		return "", needMore()
	}
	p = p[1+compLen:]

	// Extensions: TotalLen(2)
	if len(p) < 2 {
		return "", needMore()
	}
	extTotal := int(binary.BigEndian.Uint16(p[0:2]))
	p = p[2:]
	haveAllExt := len(p) >= extTotal
	if extTotal < len(p) {
		p = p[:extTotal]
	}

	for len(p) >= 4 {
		extType := binary.BigEndian.Uint16(p[0:2])
		extLen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if extLen > len(p) {
			if !haveFullRecord || !haveFullHandshake || !haveAllExt {
				return "", parseNeedMore
			}
			return "", parseInvalid
		}
		if extType == 0x0000 { // server_name
			ext := p[:extLen]
			if len(ext) < 2 {
				return "", parseInvalid
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			ext = ext[2:]
			if listLen > len(ext) {
				return "", parseInvalid
			}
			ext = ext[:listLen]
			for len(ext) >= 3 {
				nameType := ext[0]
				nameLen := int(binary.BigEndian.Uint16(ext[1:3]))
				ext = ext[3:]
				if nameLen > len(ext) {
					return "", parseInvalid
				}
				if nameType == 0x00 { // host_name
					host := strings.TrimSuffix(strings.TrimSpace(string(ext[:nameLen])), ".")
					if IsValidHostname(host) {
						return host, parseComplete
					}
					return "", parseInvalid
				}
				ext = ext[nameLen:]
			}
			return "", parseInvalid
		}
		p = p[extLen:]
	}

	if !haveFullRecord || !haveFullHandshake || !haveAllExt {
		return "", parseNeedMore
	}
	return "", parseInvalid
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

// ParseHTTPHost extracts a validated Host header (without port) from a plaintext HTTP/1.x request.
// Only newline-terminated Host header lines are accepted so split writes are never truncated.
func ParseHTTPHost(data []byte) (string, bool) {
	host, st := parseHTTPHostState(data)
	return host, st == parseComplete
}

func parseHTTPHostState(data []byte) (string, parseStatus) {
	if len(data) == 0 {
		return "", parseNeedMore
	}

	matched := false
	couldMatch := false
	for _, m := range httpMethods {
		if len(data) >= len(m) {
			if bytes.HasPrefix(data, m) {
				matched = true
				break
			}
		} else if bytes.HasPrefix(m, data) {
			couldMatch = true
		}
	}
	if !matched {
		if couldMatch {
			return "", parseNeedMore
		}
		return "", parseInvalid
	}

	// Find end of request line.
	firstNL := bytes.IndexByte(data, '\n')
	if firstNL < 0 {
		return "", parseNeedMore
	}
	reqLine := strings.TrimRight(string(data[:firstNL]), "\r")
	if !strings.Contains(reqLine, " HTTP/") {
		return "", parseInvalid
	}

	// Scan only complete '\n'-terminated header lines.
	rest := data[firstNL+1:]
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			// Trailing incomplete header line; wait for more bytes.
			return "", parseNeedMore
		}
		line := strings.TrimRight(string(rest[:nl]), "\r")
		rest = rest[nl+1:]

		if line == "" {
			// Reached end of HTTP header block without a Host header.
			return "", parseInvalid
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:colon]), "Host") {
			raw := strings.TrimSpace(line[colon+1:])
			if raw == "" {
				return "", parseInvalid
			}
			host := raw
			if h, _, err := net.SplitHostPort(raw); err == nil {
				host = h
			}
			host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
			if IsValidHostname(host) {
				return host, parseComplete
			}
			return "", parseInvalid
		}
	}

	return "", parseNeedMore
}

// IsValidHostname verifies that host is a safe DNS domain name (not an IP literal,
// containing no CR/LF, whitespace, control characters, or path/authority delimiters).
func IsValidHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '\\', '@', ':', '?', '#', '[', ']', '%':
			return false
		}
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

// Ensure io.Reader compatibility check at compile time.
var _ io.Reader = (*PrefixConn)(nil)
