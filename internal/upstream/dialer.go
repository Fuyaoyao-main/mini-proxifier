package upstream

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mini-proxifier/internal/config"
)

func validateTargetHost(host string) error {
	if host == "" {
		return fmt.Errorf("empty target host")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("invalid character in target host")
		}
	}
	if strings.ContainsAny(host, "/\\@?#") {
		return fmt.Errorf("invalid delimiter in target host")
	}
	return nil
}

// Dial connects to targetHost:targetPort through the specified SOCKS5 or HTTP CONNECT proxy.
// When targetHost is a domain name, it is sent as a hostname so the proxy performs remote DNS resolution.
func Dial(proxyCfg config.ProxyConfig, targetHost string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	return DialContext(context.Background(), proxyCfg, targetHost, targetPort, timeout)
}

// DialContext connects through the proxy while honoring ctx cancellation for instant engine shutdown.
func DialContext(ctx context.Context, proxyCfg config.ProxyConfig, targetHost string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	if err := validateTargetHost(targetHost); err != nil {
		return nil, err
	}
	if targetPort == 0 {
		return nil, fmt.Errorf("invalid target port 0")
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	dialer := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyCfg.Address)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyCfg.Address, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	var hsErr error
	var wrapped net.Conn = conn
	switch strings.ToLower(proxyCfg.Type) {
	case "socks5":
		hsErr = handshakeSOCKS5(conn, proxyCfg, targetHost, targetPort)
	case "http":
		wrapped, hsErr = handshakeHTTPConnect(conn, proxyCfg, targetHost, targetPort)
	default:
		hsErr = fmt.Errorf("unsupported proxy type %q", proxyCfg.Type)
	}
	if hsErr != nil {
		_ = conn.Close()
		return nil, hsErr
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return wrapped, nil
}

func handshakeSOCKS5(conn net.Conn, cfg config.ProxyConfig, host string, port uint16) error {
	useAuth := cfg.Username != "" || cfg.Password != ""
	if useAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return fmt.Errorf("socks5 greeting: %w", err)
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return fmt.Errorf("socks5 greeting: %w", err)
		}
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 greeting reply: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5 invalid version 0x%02x", resp[0])
	}

	switch resp[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
			return fmt.Errorf("socks5 credentials too long")
		}
		buf := make([]byte, 0, 3+len(cfg.Username)+len(cfg.Password))
		buf = append(buf, 0x01, byte(len(cfg.Username)))
		buf = append(buf, cfg.Username...)
		buf = append(buf, byte(len(cfg.Password)))
		buf = append(buf, cfg.Password...)
		if _, err := conn.Write(buf); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 auth reply: %w", err)
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("socks5 auth rejected (status 0x%02x)", authResp[1])
		}
	default:
		return fmt.Errorf("socks5 no acceptable auth method (0x%02x)", resp[1])
	}

	// Build CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5 domain too long: %s", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("socks5 invalid reply version 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed (reply code 0x%02x)", hdr[1])
	}

	// Drain BND.ADDR + BND.PORT
	var drainLen int
	switch hdr[3] {
	case 0x01:
		drainLen = 4 + 2
	case 0x04:
		drainLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fmt.Errorf("socks5 reply domain len: %w", err)
		}
		drainLen = int(l[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown reply atyp 0x%02x", hdr[3])
	}
	discard := make([]byte, drainLen)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return fmt.Errorf("socks5 reply tail: %w", err)
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func handshakeHTTPConnect(conn net.Conn, cfg config.ProxyConfig, host string, port uint16) (net.Conn, error) {
	if err := validateTargetHost(host); err != nil {
		return nil, err
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(target)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(target)
	sb.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if cfg.Username != "" || cfg.Password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(token)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return nil, fmt.Errorf("http connect write: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("http connect read response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http connect rejected: %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}
