package upstream

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"mini-proxifier/internal/config"
)

// TestResult reports proxy server connectivity and real end-to-end latency.
type TestResult struct {
	OK          bool   `json:"ok"`
	ProxyType   string `json:"proxy_type"`
	Address     string `json:"address"`
	Target      string `json:"target"`
	TCPMs       int64  `json:"tcp_ms"`
	TotalMs     int64  `json:"total_ms"`
	StatusCode  int    `json:"status_code,omitempty"`
	StatusText  string `json:"status_text,omitempty"`
	Error       string `json:"error,omitempty"`
	CheckedAtMs int64  `json:"checked_at_ms"`
}

// TestProxy verifies TCP reachability, SOCKS5/HTTP CONNECT tunnel establishment,
// and an optional HTTPS probe (default www.google.com:443 /generate_204).
func TestProxy(proxyCfg config.ProxyConfig, testHost string, testPort uint16, timeout time.Duration) TestResult {
	if testHost == "" {
		testHost = "www.google.com"
	}
	if testPort == 0 {
		testPort = 443
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	res := TestResult{
		ProxyType:   proxyCfg.Type,
		Address:     proxyCfg.Address,
		Target:      fmt.Sprintf("%s:%d", testHost, testPort),
		CheckedAtMs: time.Now().UnixMilli(),
	}

	// Step 1: TCP connect to proxy server itself.
	t0 := time.Now()
	tcpConn, err := net.DialTimeout("tcp", proxyCfg.Address, timeout)
	if err != nil {
		res.Error = fmt.Sprintf("代理端口不可达: %v", err)
		return res
	}
	res.TCPMs = time.Since(t0).Milliseconds()
	_ = tcpConn.Close()

	// Step 2: Establish full proxy tunnel to testHost:testPort.
	tStart := time.Now()
	tunnelConn, err := Dial(proxyCfg, testHost, testPort, timeout)
	if err != nil {
		res.TotalMs = time.Since(tStart).Milliseconds()
		res.Error = fmt.Sprintf("代理握手失败: %v", err)
		return res
	}
	defer tunnelConn.Close()

	_ = tunnelConn.SetDeadline(time.Now().Add(timeout))

	// Step 3: For port 443, do a real TLS handshake + HTTP HEAD /generate_204.
	var probeConn net.Conn = tunnelConn
	if testPort == 443 {
		tlsConn := tls.Client(tunnelConn, &tls.Config{
			ServerName: testHost,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.Handshake(); err != nil {
			res.TotalMs = time.Since(tStart).Milliseconds()
			res.Error = fmt.Sprintf("TLS 握手失败: %v", err)
			return res
		}
		probeConn = tlsConn
	}

	reqPath := "/generate_204"
	if !strings.Contains(strings.ToLower(testHost), "google") {
		reqPath = "/"
	}
	rawReq := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mini-Proxifier/0.2\r\nConnection: close\r\n\r\n", reqPath, testHost)
	if _, err := probeConn.Write([]byte(rawReq)); err != nil {
		res.TotalMs = time.Since(tStart).Milliseconds()
		res.Error = fmt.Sprintf("发送探测请求失败: %v", err)
		return res
	}

	resp, err := http.ReadResponse(bufio.NewReader(probeConn), &http.Request{Method: http.MethodHead})
	res.TotalMs = time.Since(tStart).Milliseconds()
	if err != nil {
		res.Error = fmt.Sprintf("读取响应失败: %v", err)
		return res
	}
	_ = resp.Body.Close()

	res.OK = true
	res.StatusCode = resp.StatusCode
	res.StatusText = resp.Status
	return res
}
