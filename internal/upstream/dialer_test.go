package upstream

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"mini-proxifier/internal/config"
)

func TestDialSOCKS5Domain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var gotDomain string
	var gotPort uint16
	done := make(chan error, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()

		var greet [3]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil {
			done <- err
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})

		var reqHdr [5]byte
		if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
			done <- err
			return
		}
		if reqHdr[3] != 0x03 {
			done <- io.ErrUnexpectedEOF
			return
		}
		dom := make([]byte, reqHdr[4])
		if _, err := io.ReadFull(conn, dom); err != nil {
			done <- err
			return
		}
		var pbuf [2]byte
		if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
			done <- err
			return
		}
		gotDomain = string(dom)
		gotPort = binary.BigEndian.Uint16(pbuf[:])

		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		_, _ = conn.Write([]byte("hello-socks5"))
		done <- nil
	}()

	c, err := Dial(config.ProxyConfig{Type: "socks5", Address: ln.Addr().String()}, "generativelanguage.googleapis.com", 443, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial socks5 failed: %v", err)
	}
	defer c.Close()

	payload, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("mock socks5 error: %v", err)
	}
	if gotDomain != "generativelanguage.googleapis.com" || gotPort != 443 {
		t.Fatalf("mock saw %s:%d", gotDomain, gotPort)
	}
	if string(payload) != "hello-socks5" {
		t.Fatalf("payload = %q", string(payload))
	}
}

func TestDialHTTPConnectWithTrailingBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var gotReqLine string
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, _ := br.ReadString('\n')
		gotReqLine = strings.TrimSpace(line)
		for {
			l, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(l) == "" {
				break
			}
		}
		// Send HTTP 200 and immediate banner in a single write to test bufferedConn preservation.
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nBANNER-OK"))
	}()

	c, err := Dial(config.ProxyConfig{Type: "http", Address: ln.Addr().String()}, "example.com", 443, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial http failed: %v", err)
	}
	defer c.Close()

	data, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if gotReqLine != "CONNECT example.com:443 HTTP/1.1" {
		t.Fatalf("unexpected CONNECT line: %q", gotReqLine)
	}
	if string(data) != "BANNER-OK" {
		t.Fatalf("trailing bytes lost: got %q, want BANNER-OK", string(data))
	}
}

func TestDialRejectsCRLFInHost(t *testing.T) {
	_, err := Dial(config.ProxyConfig{Type: "http", Address: "127.0.0.1:1"}, "evil.test\r\nX-Injected: 1", 443, time.Second)
	if err == nil {
		t.Fatal("expected error for CRLF in target host")
	}
}

func TestProxyProbeRejectsErrorHTTPStatus(t *testing.T) {
	// Mock HTTP CONNECT proxy returning 200 Connection Established, then target returning 502 Bad Gateway.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if !strings.HasPrefix(line, "CONNECT ") {
					return
				}
				for {
					l, err := br.ReadString('\n')
					if err != nil || strings.TrimSpace(l) == "" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				// Read target HEAD request and respond 502.
				for {
					l, err := br.ReadString('\n')
					if err != nil || strings.TrimSpace(l) == "" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			}(conn)
		}
	}()

	res := TestProxy(config.ProxyConfig{Type: "http", Address: ln.Addr().String()}, "example.test", 80, 2*time.Second)
	if res.OK || res.HTTPOK {
		t.Fatalf("expected 502 response to fail probe, got %+v", res)
	}
	if !res.TCPOK || !res.TunnelOK || res.StatusCode != 502 {
		t.Fatalf("expected stage breakdown tcp=true tunnel=true status=502, got %+v", res)
	}
}
