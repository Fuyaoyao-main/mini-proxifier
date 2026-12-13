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
	"mini-proxifier/internal/version"
)

// TestResult reports proxy server connectivity by stage (TCP, proxy tunnel, TLS, HTTP status expectation).
type TestResult struct {
	OK             bool   `json:"ok"`
	ProxyType      string `json:"proxy_type"`
	Address        string `json:"address"`
	Target         string `json:"target"`
	TCPMs          int64  `json:"tcp_ms"`
	TotalMs        int64  `json:"total_ms"`
	TCPOK          bool   `json:"tcp_ok"`
	TunnelOK       bool   `json:"tunnel_ok"`
	TLSOK          bool   `json:"tls_ok"`
	HTTPOK         bool   `json:"http_ok"`
	ExpectedStatus string `json:"expected_status,omitempty"`
	StatusCode     int    `json:"status_code,omitempty"`
	StatusText     string `json:"status_text,omitempty"`
	Error          string `json:"error,omitempty"`
	CheckedAtMs    int64  `json:"checked_at_ms"`
}

// TestProxy verifies TCP reachability, SOCKS5/HTTP CONNECT tunnel establishment,
// TLS handshake (on port 443), and whether the HTTP response status matches expectations.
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

	if _, _, err := config.ValidateHostPort(proxyCfg.Address); err != nil {
		res.Error = fmt.Sprintf("代理地址无效: %v", err)
		return res
	}
	if err := validateTargetHost(testHost); err != nil {
		res.Error = fmt.Sprintf("探测目标主机无效: %v", err)
		return res
	}

	// Step 1: TCP connect to proxy server itself.
	t0 := time.Now()
	tcpConn, err := net.DialTimeout("tcp", proxyCfg.Address, timeout)
	if err != nil {
		res.Error = fmt.Sprintf("代理端口不可达: %v", err)
		return res
	}
	res.TCPMs = time.Since(t0).Milliseconds()
	res.TCPOK = true
	_ = tcpConn.Close()

	// Step 2: Establish full proxy tunnel to testHost:testPort.
	tStart := time.Now()
	tunnelConn, err := Dial(proxyCfg, testHost, testPort, timeout)
	if err != nil {
		res.TotalMs = time.Since(tStart).Milliseconds()
		res.Error = fmt.Sprintf("代理隧道建立失败: %v", err)
		return res
	}
	defer tunnelConn.Close()
	res.TunnelOK = true

	_ = tunnelConn.SetDeadline(time.Now().Add(timeout))

	// Step 3: For port 443, perform a real TLS handshake.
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
		res.TLSOK = true
		probeConn = tlsConn
	}

	reqPath := "/generate_204"
	isGenerate204 := true
	if !strings.Contains(strings.ToLower(testHost), "google") {
		reqPath = "/"
		isGenerate204 = false
	}
	if isGenerate204 {
		res.ExpectedStatus = "204"
	} else {
		res.ExpectedStatus = "2xx/3xx"
	}

	rawReq := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mini-Proxifier/%s\r\nConnection: close\r\n\r\n", reqPath, testHost, version.Version)
	if _, err := probeConn.Write([]byte(rawReq)); err != nil {
		res.TotalMs = time.Since(tStart).Milliseconds()
		res.Error = fmt.Sprintf("发送探测请求失败: %v", err)
		return res
	}

	resp, err := http.ReadResponse(bufio.NewReader(probeConn), &http.Request{Method: http.MethodHead})
	res.TotalMs = time.Since(tStart).Milliseconds()
	if err != nil {
		res.Error = fmt.Sprintf("读取 HTTP 响应失败: %v", err)
		return res
	}
	_ = resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.StatusText = resp.Status

	var statusMatched bool
	if isGenerate204 {
		statusMatched = resp.StatusCode == http.StatusNoContent
	} else {
		statusMatched = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	res.HTTPOK = statusMatched
	res.OK = statusMatched
	if !statusMatched {
		res.Error = fmt.Sprintf("隧道已连通，但目标返回非预期状态 %s（期望 %s）", resp.Status, res.ExpectedStatus)
	}
	return res
}
