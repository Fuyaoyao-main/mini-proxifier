package upstream

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mini-proxifier/internal/config"
	"mini-proxifier/internal/version"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultNodeCheckTimeout = 12 * time.Second
	defaultGoogleCheckURL   = "https://www.google.com/"
	maxGoogleRedirects      = 6
	maxGoogleBodyBytes      = 256 * 1024
	maxIPBodyBytes          = 64 * 1024
	googleBrowserUserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type IPProvider struct {
	Name string
	URL  string
	Kind string // "ipwho", "ipinfo", "ipapi", "cloudflare"
}
type NodeCheckOptions struct {
	Timeout     time.Duration
	GoogleURL   string
	IPProviders []IPProvider
	TLSConfig   *tls.Config
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}
type NodeCheckResult struct {
	OK                  bool     `json:"ok"`
	NodeStatus          string   `json:"node_status"`
	Summary             string   `json:"summary"`
	ProxyType           string   `json:"proxy_type"`
	Address             string   `json:"address"`
	ExitIP              string   `json:"exit_ip,omitempty"`
	Country             string   `json:"country,omitempty"`
	CountryCode         string   `json:"country_code,omitempty"`
	Region              string   `json:"region,omitempty"`
	City                string   `json:"city,omitempty"`
	ASN                 string   `json:"asn,omitempty"`
	Org                 string   `json:"org,omitempty"`
	ISP                 string   `json:"isp,omitempty"`
	Timezone            string   `json:"timezone,omitempty"`
	IPSource            string   `json:"ip_source,omitempty"`
	IPError             string   `json:"ip_error,omitempty"`
	GoogleChecked       bool     `json:"google_checked"`
	GoogleStatusCode    int      `json:"google_status_code,omitempty"`
	GoogleFinalURL      string   `json:"google_final_url,omitempty"`
	GoogleRedirectChain []string `json:"google_redirect_chain,omitempty"`
	GoogleRedirectedHK  bool     `json:"google_redirected_hk"`
	GoogleRegionHint    string   `json:"google_region_hint,omitempty"`
	GoogleLatencyMs     int64    `json:"google_latency_ms"`
	GoogleError         string   `json:"google_error,omitempty"`
	TotalMs             int64    `json:"total_ms"`
	CheckedAtMs         int64    `json:"checked_at_ms"`
	Error               string   `json:"error,omitempty"`
}
type googleProbeResult struct {
	checked       bool
	statusCode    int
	finalURL      string
	redirectChain []string
	redirectedHK  bool
	sorryDetected bool
	regionHint    string
	latencyMs     int64
	errMsg        string
}
type ipProbeResult struct {
	exitIP      string
	country     string
	countryCode string
	region      string
	city        string
	asn         string
	org         string
	isp         string
	timezone    string
	source      string
	errMsg      string
}

func DefaultIPProviders() []IPProvider {
	return []IPProvider{
		{Name: "ipwho.is", URL: "https://ipwho.is/", Kind: "ipwho"},
		{Name: "ipinfo.io", URL: "https://ipinfo.io/json", Kind: "ipinfo"},
		{Name: "ip-api.com", URL: "http://ip-api.com/json/?fields=status,message,country,countryCode,regionName,city,isp,org,as,query&lang=zh-CN", Kind: "ipapi"},
		{Name: "cloudflare", URL: "https://www.cloudflare.com/cdn-cgi/trace", Kind: "cloudflare"},
	}
}
func CheckProxyNode(ctx context.Context, proxyCfg config.ProxyConfig, timeout time.Duration) NodeCheckResult {
	return CheckProxyNodeWithOptions(ctx, proxyCfg, NodeCheckOptions{Timeout: timeout})
}
func CheckProxyNodeWithOptions(ctx context.Context, proxyCfg config.ProxyConfig, opts NodeCheckOptions) NodeCheckResult {
	tStart := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultNodeCheckTimeout
	}
	res := NodeCheckResult{
		ProxyType:   proxyCfg.Type,
		Address:     proxyCfg.Address,
		CheckedAtMs: tStart.UnixMilli(),
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		if _, _, err := config.ValidateHostPort(proxyCfg.Address); err != nil {
			res.NodeStatus = "error"
			res.Error = fmt.Sprintf("代理地址无效: %v", err)
			res.Summary = res.Error
			res.TotalMs = time.Since(tStart).Milliseconds()
			return res
		}
		pt := strings.ToLower(strings.TrimSpace(proxyCfg.Type))
		if pt != "socks5" && pt != "http" {
			res.NodeStatus = "error"
			res.Error = fmt.Sprintf("不支持的代理协议: %q", proxyCfg.Type)
			res.Summary = res.Error
			res.TotalMs = time.Since(tStart).Milliseconds()
			return res
		}
		dialFn = func(dctx context.Context, _ string, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
			}
			portNum, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil || portNum == 0 {
				return nil, fmt.Errorf("invalid target port %q", portStr)
			}
			return DialContext(dctx, proxyCfg, host, uint16(portNum), timeout)
		}
	}
	googleURL := strings.TrimSpace(opts.GoogleURL)
	if googleURL == "" {
		googleURL = defaultGoogleCheckURL
	}
	providers := opts.IPProviders
	if len(providers) == 0 {
		providers = DefaultIPProviders()
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.TLSConfig != nil {
		tlsCfg = opts.TLSConfig.Clone()
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		DialContext:           dialFn,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   min(timeout, 8*time.Second),
		ResponseHeaderTimeout: min(timeout, 10*time.Second),
	}
	defer tr.CloseIdleConnections()
	var (
		gRes googleProbeResult
		iRes ipProbeResult
		wg   sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		gRes = probeGoogle(runCtx, tr, googleURL, timeout)
	}()
	go func() {
		defer wg.Done()
		iRes = probeExitIP(runCtx, tr, providers, timeout)
	}()
	wg.Wait()
	res.ExitIP, res.Country, res.CountryCode = iRes.exitIP, iRes.country, iRes.countryCode
	res.Region, res.City, res.ASN = iRes.region, iRes.city, iRes.asn
	res.Org, res.ISP, res.Timezone = iRes.org, iRes.isp, iRes.timezone
	res.IPSource, res.IPError = iRes.source, iRes.errMsg
	res.GoogleChecked, res.GoogleStatusCode = gRes.checked, gRes.statusCode
	res.GoogleFinalURL, res.GoogleRedirectChain = gRes.finalURL, gRes.redirectChain
	res.GoogleRedirectedHK, res.GoogleRegionHint = gRes.redirectedHK, gRes.regionHint
	res.GoogleLatencyMs, res.GoogleError = gRes.latencyMs, gRes.errMsg
	res.TotalMs = time.Since(tStart).Milliseconds()
	switch {
	case res.GoogleRedirectedHK:
		res.OK, res.NodeStatus = false, "abnormal"
		res.Summary = "异常：访问 Google 重定向至 google.com.hk"
	case res.GoogleError != "":
		res.OK, res.NodeStatus = false, "error"
		res.Error = res.GoogleError
		res.Summary = "检测失败：" + res.GoogleError
	case gRes.sorryDetected || res.GoogleStatusCode == http.StatusTooManyRequests || res.GoogleStatusCode == http.StatusForbidden:
		res.OK, res.NodeStatus = false, "warn"
		if gRes.sorryDetected {
			res.Summary = "受限：访问 Google 触发风控或重定向至验证码页 (/sorry)"
		} else {
			res.Summary = fmt.Sprintf("受限：Google 返回 HTTP %d（风控/验证码受限）", res.GoogleStatusCode)
		}
	case res.GoogleStatusCode >= 200 && res.GoogleStatusCode < 300:
		res.OK, res.NodeStatus = true, "ok"
		res.Summary = "正常：访问 Google 未重定向至 google.com.hk"
	default:
		res.OK, res.NodeStatus = false, "error"
		res.Error = fmt.Sprintf("Google 返回非预期状态 HTTP %d", res.GoogleStatusCode)
		res.Summary = "检测失败：" + res.Error
	}
	return res
}
func probeGoogle(ctx context.Context, tr *http.Transport, targetURL string, timeout time.Duration) googleProbeResult {
	var out googleProbeResult
	t0 := time.Now()
	var (
		chain                 []string
		redirectedHK          bool
		hkFinalURL            string
		sorryDetected         bool
		sorryFinalURL         string
		redirectLimitExceeded bool
	)
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			nextURL := req.URL.String()
			chain = append(chain, nextURL)
			if isGoogleHKHost(req.URL.Hostname()) {
				redirectedHK, hkFinalURL = true, nextURL
				return http.ErrUseLastResponse
			}
			if isGoogleSorryURL(req.URL) {
				sorryDetected, sorryFinalURL = true, nextURL
				return http.ErrUseLastResponse
			}
			if len(via) >= maxGoogleRedirects {
				redirectLimitExceeded = true
				return http.ErrUseLastResponse
			}
			req.Header.Set("User-Agent", googleBrowserUserAgent)
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		out.latencyMs = time.Since(t0).Milliseconds()
		out.errMsg = fmt.Sprintf("构造 Google 探测请求失败: %v", err)
		return out
	}
	req.Header.Set("User-Agent", googleBrowserUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := client.Do(req)
	out.latencyMs = time.Since(t0).Milliseconds()
	out.redirectChain = chain
	if err != nil {
		out.redirectedHK, out.finalURL = redirectedHK, hkFinalURL
		out.errMsg = formatNodeCheckError(err)
		return out
	}
	defer resp.Body.Close()
	out.checked, out.statusCode = true, resp.StatusCode
	out.redirectedHK, out.sorryDetected = redirectedHK, sorryDetected
	if redirectedHK {
		out.finalURL = hkFinalURL
		return out
	}
	if sorryDetected {
		out.finalURL = sorryFinalURL
		return out
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.finalURL = resp.Request.URL.String()
		if isGoogleHKHost(resp.Request.URL.Hostname()) {
			out.redirectedHK = true
			return out
		}
		if isGoogleSorryURL(resp.Request.URL) {
			out.sorryDetected = true
			return out
		}
	} else {
		out.finalURL = targetURL
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" && resp.Request != nil && resp.Request.URL != nil {
			if resolvedLoc, rerr := resp.Request.URL.Parse(loc); rerr == nil {
				if isGoogleHKHost(resolvedLoc.Hostname()) {
					out.redirectedHK, out.finalURL = true, resolvedLoc.String()
					return out
				}
				if isGoogleSorryURL(resolvedLoc) {
					out.sorryDetected, out.finalURL = true, resolvedLoc.String()
					return out
				}
			}
		}
	}
	if redirectLimitExceeded {
		out.errMsg = fmt.Sprintf("Google 重定向次数超过上限 (%d 次)", maxGoogleRedirects)
		return out
	}
	if !out.redirectedHK && resp.StatusCode == http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxGoogleBodyBytes))
		out.regionHint = extractGoogleRegionHint(body)
	}
	return out
}
func probeExitIP(ctx context.Context, tr *http.Transport, providers []IPProvider, timeout time.Duration) ipProbeResult {
	var errs []string
	perTimeout := min(max(timeout/2, 2*time.Second), 6*time.Second)
	if timeout < 2*time.Second {
		perTimeout = timeout
	}
	client := &http.Client{Transport: tr}
	for _, prov := range providers {
		if ctx.Err() != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", prov.Name, ctx.Err()))
			break
		}
		pctx, cancel := context.WithTimeout(ctx, perTimeout)
		parsed, err := querySingleIPProvider(pctx, client, prov)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", prov.Name, err))
			continue
		}
		parsed.source = prov.Name
		return parsed
	}
	return ipProbeResult{errMsg: strings.Join(errs, "; ")}
}
func validateExitIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty ip")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		display := s
		if len(display) > 64 {
			display = display[:64] + "..."
		}
		return "", fmt.Errorf("invalid ip %q: %w", display, err)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("invalid ip %q: zone not allowed", s)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return "", fmt.Errorf("invalid ip %q: unspecified address", s)
	}
	if addr.IsMulticast() {
		return "", fmt.Errorf("invalid ip %q: multicast address", s)
	}
	return addr.String(), nil
}
func querySingleIPProvider(ctx context.Context, client *http.Client, prov IPProvider) (ipProbeResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, prov.URL, nil)
	if err != nil {
		return ipProbeResult{}, err
	}
	req.Header.Set("User-Agent", "Mini-Proxifier/"+version.Version)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := client.Do(req)
	if err != nil {
		return ipProbeResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ipProbeResult{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIPBodyBytes))
	if err != nil {
		return ipProbeResult{}, err
	}
	var parsed ipProbeResult
	switch strings.ToLower(strings.TrimSpace(prov.Kind)) {
	case "ipwho":
		parsed, err = parseIPWho(body)
	case "ipinfo":
		parsed, err = parseIPInfo(body)
	case "ipapi":
		parsed, err = parseIPAPI(body)
	case "cloudflare":
		parsed, err = parseCloudflareTrace(body)
	default:
		return ipProbeResult{}, fmt.Errorf("unsupported provider kind %q", prov.Kind)
	}
	if err != nil {
		return ipProbeResult{}, err
	}
	normalizedIP, err := validateExitIP(parsed.exitIP)
	if err != nil {
		return ipProbeResult{}, err
	}
	parsed.exitIP = normalizedIP
	return parsed, nil
}
func parseIPWho(body []byte) (ipProbeResult, error) {
	var raw struct {
		IP          string `json:"ip"`
		Success     bool   `json:"success"`
		Message     string `json:"message"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
		Timezone struct {
			ID string `json:"id"`
		} `json:"timezone"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return ipProbeResult{}, fmt.Errorf("json decode: %w", err)
	}
	if !raw.Success {
		if msg := strings.TrimSpace(raw.Message); msg != "" {
			return ipProbeResult{}, errors.New(msg)
		}
		return ipProbeResult{}, errors.New("success=false")
	}
	ip, err := validateExitIP(raw.IP)
	if err != nil {
		return ipProbeResult{}, err
	}
	asn := ""
	if raw.Connection.ASN > 0 {
		asn = fmt.Sprintf("AS%d", raw.Connection.ASN)
	}
	return ipProbeResult{
		exitIP: ip, country: strings.TrimSpace(raw.Country),
		countryCode: strings.ToUpper(strings.TrimSpace(raw.CountryCode)),
		region:      strings.TrimSpace(raw.Region), city: strings.TrimSpace(raw.City),
		asn: asn, org: strings.TrimSpace(raw.Connection.Org),
		isp: strings.TrimSpace(raw.Connection.ISP), timezone: strings.TrimSpace(raw.Timezone.ID),
	}, nil
}
func parseIPInfo(body []byte) (ipProbeResult, error) {
	var raw struct {
		IP       string `json:"ip"`
		City     string `json:"city"`
		Region   string `json:"region"`
		Country  string `json:"country"`
		Org      string `json:"org"`
		Timezone string `json:"timezone"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return ipProbeResult{}, fmt.Errorf("json decode: %w", err)
	}
	ip, err := validateExitIP(raw.IP)
	if err != nil {
		return ipProbeResult{}, err
	}
	asn, org := splitASAndOrg(raw.Org)
	cc := strings.ToUpper(strings.TrimSpace(raw.Country))
	return ipProbeResult{
		exitIP: ip, country: cc, countryCode: cc,
		region: strings.TrimSpace(raw.Region), city: strings.TrimSpace(raw.City),
		asn: asn, org: org, timezone: strings.TrimSpace(raw.Timezone),
	}, nil
}
func parseIPAPI(body []byte) (ipProbeResult, error) {
	var raw struct {
		Status      string `json:"status"`
		Message     string `json:"message"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Query       string `json:"query"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return ipProbeResult{}, fmt.Errorf("json decode: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(raw.Status), "success") {
		if msg := strings.TrimSpace(raw.Message); msg != "" {
			return ipProbeResult{}, errors.New(msg)
		}
		return ipProbeResult{}, errors.New("status=" + raw.Status)
	}
	ip, err := validateExitIP(raw.Query)
	if err != nil {
		return ipProbeResult{}, err
	}
	asn, asOrg := splitASAndOrg(raw.AS)
	org := strings.TrimSpace(raw.Org)
	if org == "" {
		org = asOrg
	}
	return ipProbeResult{
		exitIP: ip, country: strings.TrimSpace(raw.Country),
		countryCode: strings.ToUpper(strings.TrimSpace(raw.CountryCode)),
		region:      strings.TrimSpace(raw.RegionName), city: strings.TrimSpace(raw.City),
		asn: asn, org: org, isp: strings.TrimSpace(raw.ISP),
	}, nil
}
func parseCloudflareTrace(body []byte) (ipProbeResult, error) {
	var rawIP, loc string
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "ip":
			rawIP = strings.TrimSpace(v)
		case "loc":
			loc = strings.ToUpper(strings.TrimSpace(v))
		}
	}
	ip, err := validateExitIP(rawIP)
	if err != nil {
		return ipProbeResult{}, err
	}
	return ipProbeResult{exitIP: ip, country: loc, countryCode: loc}, nil
}
func splitASAndOrg(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.HasPrefix(strings.ToUpper(s), "AS") {
		if idx := strings.IndexByte(s, ' '); idx > 2 {
			return strings.ToUpper(strings.TrimSpace(s[:idx])), strings.TrimSpace(s[idx+1:])
		}
		return strings.ToUpper(s), ""
	}
	return "", s
}
func isGoogleHKHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "google.com.hk" || strings.HasSuffix(h, ".google.com.hk")
}
func isGoogleSorryURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if h == "sorry.google.com" || strings.HasSuffix(h, ".sorry.google.com") {
		return true
	}
	p := strings.ToLower(u.Path)
	return p == "/sorry" || strings.HasPrefix(p, "/sorry/")
}

var (
	reGoogleRegionFooter    = regexp.MustCompile(`<div[^>]*class="[^"]*\b(?:uU7dJb|O3yKUb)\b[^"]*"[^>]*>([^<]{1,64})</div>`)
	reGoogleRegionSpan      = regexp.MustCompile(`<span[^>]*class="[^"]*\bQ8LRLc\b[^"]*"[^>]*>([^<]{1,64})</span>`)
	reGoogleTermsLangRegion = regexp.MustCompile(`policies\.google\.com/terms\?hl=[a-zA-Z]{2,3}-([A-Z]{2})\b`)
)

func extractGoogleRegionHint(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	for _, re := range []*regexp.Regexp{reGoogleRegionFooter, reGoogleRegionSpan} {
		if m := re.FindSubmatch(body); len(m) == 2 {
			if s := strings.TrimSpace(string(m[1])); s != "" {
				return s
			}
		}
	}
	if m := reGoogleTermsLangRegion.FindSubmatch(body); len(m) == 2 {
		if cc := strings.TrimSpace(string(m[1])); cc != "" {
			return cc
		}
	}
	return ""
}
func formatNodeCheckError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("请求超时: %v", err)
	}
	if errors.Is(err, context.Canceled) {
		return "检测已取消"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Sprintf("请求超时: %v", err)
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	if strings.Contains(low, "tls") || strings.Contains(low, "x509") {
		return fmt.Sprintf("TLS 握手失败: %s", msg)
	}
	if strings.Contains(low, "dial proxy") || strings.Contains(low, "socks5") || strings.Contains(low, "http connect") {
		return fmt.Sprintf("代理隧道建立失败: %s", msg)
	}
	return fmt.Sprintf("请求失败: %s", msg)
}
