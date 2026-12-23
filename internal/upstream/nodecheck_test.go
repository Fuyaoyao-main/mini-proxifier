package upstream

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"mini-proxifier/internal/config"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func localTestDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func newCFTraceServer(t *testing.T, ip, loc string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ip=" + ip + "\nloc=" + loc + "\n"))
	}))
}
func TestCheckProxyNodeOK(t *testing.T) {
	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><div class="uU7dJb">Singapore</div></body></html>`))
	}))
	defer gSrv.Close()
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.42","success":true,"country":"Singapore","country_code":"sg","region":"Central","city":"Singapore","connection":{"asn":13335,"org":"Cloudflare, Inc.","isp":"Cloudflare"},"timezone":{"id":"Asia/Singapore"}}`))
	}))
	defer ipSrv.Close()
	res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
		Timeout:     3 * time.Second,
		GoogleURL:   gSrv.URL + "/",
		IPProviders: []IPProvider{{Name: "ipwho.is", URL: ipSrv.URL, Kind: "ipwho"}},
		DialContext: localTestDialContext,
	})
	if !res.OK || res.NodeStatus != "ok" || !res.GoogleChecked || res.GoogleStatusCode != 200 || res.GoogleRedirectedHK {
		t.Fatalf("unexpected ok result: %+v", res)
	}
	if res.GoogleRegionHint != "Singapore" || res.ExitIP != "203.0.113.42" || res.CountryCode != "SG" || res.ASN != "AS13335" || res.IPSource != "ipwho.is" {
		t.Fatalf("unexpected metadata: %+v", res)
	}
}
func TestCheckProxyNodeRedirectHK(t *testing.T) {
	ipSrv := newCFTraceServer(t, "198.51.100.10", "HK")
	defer ipSrv.Close()
	t.Run("single hop", func(t *testing.T) {
		gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://www.google.com.hk/?gfe_rd=cr", http.StatusFound)
		}))
		defer gSrv.Close()
		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
			Timeout:     3 * time.Second,
			GoogleURL:   gSrv.URL + "/",
			IPProviders: []IPProvider{{Name: "cloudflare", URL: ipSrv.URL, Kind: "cloudflare"}},
			DialContext: localTestDialContext,
		})
		if res.OK || res.NodeStatus != "abnormal" || !res.GoogleRedirectedHK {
			t.Fatalf("expected abnormal HK result, got %+v", res)
		}
		if res.GoogleFinalURL != "https://www.google.com.hk/?gfe_rd=cr" || len(res.GoogleRedirectChain) != 1 || !strings.Contains(res.Summary, "google.com.hk") {
			t.Fatalf("unexpected HK fields: %+v", res)
		}
	})
	t.Run("multi hop", func(t *testing.T) {
		var gSrv *httptest.Server
		gSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				http.Redirect(w, r, gSrv.URL+"/step1", http.StatusMovedPermanently)
			case "/step1":
				http.Redirect(w, r, "https://google.com.hk/webhp", http.StatusFound)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer gSrv.Close()
		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "http", Address: "127.0.0.1:8080"}, NodeCheckOptions{
			Timeout:     3 * time.Second,
			GoogleURL:   gSrv.URL + "/",
			IPProviders: []IPProvider{{Name: "cloudflare", URL: ipSrv.URL, Kind: "cloudflare"}},
			DialContext: localTestDialContext,
		})
		if res.OK || res.NodeStatus != "abnormal" || !res.GoogleRedirectedHK || len(res.GoogleRedirectChain) != 2 || res.GoogleFinalURL != "https://google.com.hk/webhp" {
			t.Fatalf("expected multi-hop HK abnormal, got %+v", res)
		}
	})
}
func TestCheckProxyNodeWarnSorryAnd429(t *testing.T) {
	ipSrv := newCFTraceServer(t, "198.51.100.20", "US")
	defer ipSrv.Close()
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"sorry", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://sorry.google.com/sorry/index", http.StatusFound)
		}},
		{"429", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gSrv := httptest.NewServer(tc.handler)
			defer gSrv.Close()
			res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
				Timeout:     3 * time.Second,
				GoogleURL:   gSrv.URL + "/",
				IPProviders: []IPProvider{{Name: "cloudflare", URL: ipSrv.URL, Kind: "cloudflare"}},
				DialContext: localTestDialContext,
			})
			if res.OK || res.NodeStatus != "warn" || res.GoogleRedirectedHK {
				t.Fatalf("expected warn for %s, got %+v", tc.name, res)
			}
		})
	}
}
func TestCheckProxyNodeIPProviderFallback(t *testing.T) {
	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer gSrv.Close()
	failWho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":false,"message":"limited"}`))
	}))
	defer failWho.Close()
	failInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer failInfo.Close()
	failAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"fail","message":"reserved"}`))
	}))
	defer failAPI.Close()
	okCF := newCFTraceServer(t, "198.51.100.77", "JP")
	defer okCF.Close()
	res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
		Timeout:   3 * time.Second,
		GoogleURL: gSrv.URL + "/",
		IPProviders: []IPProvider{
			{Name: "ipwho.is", URL: failWho.URL, Kind: "ipwho"},
			{Name: "ipinfo.io", URL: failInfo.URL, Kind: "ipinfo"},
			{Name: "ip-api.com", URL: failAPI.URL, Kind: "ipapi"},
			{Name: "cloudflare", URL: okCF.URL, Kind: "cloudflare"},
		},
		DialContext: localTestDialContext,
	})
	if !res.OK || res.ExitIP != "198.51.100.77" || res.CountryCode != "JP" || res.IPSource != "cloudflare" || res.IPError != "" {
		t.Fatalf("expected cloudflare fallback, got %+v", res)
	}
}
func TestCheckProxyNodeInvalidOrUnreachableProxy(t *testing.T) {
	if res := CheckProxyNode(context.Background(), config.ProxyConfig{Type: "socks5", Address: "bad-addr"}, time.Second); res.OK || res.NodeStatus != "error" {
		t.Fatalf("expected error for invalid addr, got %+v", res)
	}
	if res := CheckProxyNode(context.Background(), config.ProxyConfig{Type: "ftp", Address: "127.0.0.1:7890"}, time.Second); res.OK || res.NodeStatus != "error" {
		t.Fatalf("expected error for invalid type, got %+v", res)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: closedAddr}, NodeCheckOptions{
		Timeout:     1500 * time.Millisecond,
		GoogleURL:   "http://127.0.0.1:1/",
		IPProviders: []IPProvider{{Name: "cloudflare", URL: "http://127.0.0.1:1/trace", Kind: "cloudflare"}},
	})
	if res.OK || res.NodeStatus != "error" || res.Error == "" {
		t.Fatalf("expected error for unreachable proxy, got %+v", res)
	}
}
func TestCheckProxyNodeViaMockHTTPConnectProxy(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/google":
			_, _ = w.Write([]byte(`<html><body><span class="Q8LRLc">Japan</span></body></html>`))
		case "/ip":
			_, _ = w.Write([]byte(`{"ip":"203.0.113.99","city":"Tokyo","region":"Tokyo","country":"JP","org":"AS2497 IIJ","timezone":"Asia/Tokyo"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer targetSrv.Close()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("demo:secret-pass"))
	var mu sync.Mutex
	var connects, authOKCnt int
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				fields := strings.Fields(strings.TrimSpace(reqLine))
				if len(fields) < 2 || fields[0] != http.MethodConnect {
					return
				}
				authOK := false
				for {
					l, err := br.ReadString('\n')
					if err != nil || strings.TrimSpace(l) == "" {
						break
					}
					if strings.HasPrefix(strings.ToLower(l), "proxy-authorization:") && strings.TrimSpace(l[len("proxy-authorization:"):]) == expectedAuth {
						authOK = true
					}
				}
				mu.Lock()
				connects++
				if authOK {
					authOKCnt++
				}
				mu.Unlock()
				if !authOK {
					_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
					return
				}
				up, err := net.DialTimeout("tcp", fields[1], 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(up, br)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(conn, up)
					if cw, ok := conn.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				wg.Wait()
			}(c)
		}
	}()
	res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{
		Type: "http", Address: proxyLn.Addr().String(), Username: "demo", Password: "secret-pass",
	}, NodeCheckOptions{
		Timeout:     4 * time.Second,
		GoogleURL:   targetSrv.URL + "/google",
		IPProviders: []IPProvider{{Name: "ipinfo.io", URL: targetSrv.URL + "/ip", Kind: "ipinfo"}},
	})
	if !res.OK || res.NodeStatus != "ok" || res.ExitIP != "203.0.113.99" || res.ASN != "AS2497" || res.GoogleRegionHint != "Japan" {
		t.Fatalf("unexpected proxy chain result: %+v", res)
	}
	mu.Lock()
	c, a := connects, authOKCnt
	mu.Unlock()
	if c < 2 || a < 2 {
		t.Fatalf("expected >=2 authenticated CONNECT tunnels, got %d/%d", a, c)
	}
}

func TestExtractGoogleRegionHintFormats(t *testing.T) {
	if got := extractGoogleRegionHint([]byte(`<div class="O3yKUb">Singapore</div>`)); got != "Singapore" {
		t.Fatalf("O3yKUb hint = %q, want Singapore", got)
	}
	if got := extractGoogleRegionHint([]byte(`<a href="https://policies.google.com/terms?hl=en-SG&amp;fg=1">Terms</a>`)); got != "SG" {
		t.Fatalf("terms hl hint = %q, want SG", got)
	}
}

func TestCheckProxyNodeGoogleRedirectLimitAndUncompleted3xx(t *testing.T) {
	ipSrv := newCFTraceServer(t, "198.51.100.30", "US")
	defer ipSrv.Close()

	t.Run("redirect limit exceeded", func(t *testing.T) {
		var hops atomic.Int32
		var gSrv *httptest.Server
		gSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hops.Add(1)
			http.Redirect(w, r, fmt.Sprintf("%s/hop/%d", gSrv.URL, n), http.StatusFound)
		}))
		defer gSrv.Close()

		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
			Timeout:     3 * time.Second,
			GoogleURL:   gSrv.URL + "/",
			IPProviders: []IPProvider{{Name: "cloudflare", URL: ipSrv.URL, Kind: "cloudflare"}},
			DialContext: localTestDialContext,
		})
		if res.OK || res.NodeStatus != "error" || res.GoogleRedirectedHK {
			t.Fatalf("expected error on redirect limit exceeded, got %+v", res)
		}
		if !strings.Contains(res.GoogleError, "重定向次数超过上限") || res.Error != res.GoogleError {
			t.Fatalf("expected redirect limit message in GoogleError/Error, got %+v", res)
		}
		if len(res.GoogleRedirectChain) != maxGoogleRedirects {
			t.Fatalf("redirect chain len = %d, want %d", len(res.GoogleRedirectChain), maxGoogleRedirects)
		}
	})

	t.Run("302 without Location header", func(t *testing.T) {
		gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusFound)
		}))
		defer gSrv.Close()

		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
			Timeout:     3 * time.Second,
			GoogleURL:   gSrv.URL + "/",
			IPProviders: []IPProvider{{Name: "cloudflare", URL: ipSrv.URL, Kind: "cloudflare"}},
			DialContext: localTestDialContext,
		})
		if res.OK || res.NodeStatus != "error" || res.GoogleStatusCode != http.StatusFound || res.Error == "" {
			t.Fatalf("expected error for 302 without Location, got %+v", res)
		}
	})

	t.Run("last hop redirects to google.com.hk", func(t *testing.T) {
		var hops atomic.Int32
		var gSrv *httptest.Server
		gSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := int(hops.Add(1))
			if n < maxGoogleRedirects {
				http.Redirect(w, r, fmt.Sprintf("%s/hop/%d", gSrv.URL, n), http.StatusFound)
				return
			}
			http.Redirect(w, r, "https://www.google.com.hk/?gfe_rd=cr", http.StatusFound)
		}))
		defer gSrv.Close()

		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
			Timeout:     3 * time.Second,
			GoogleURL:   gSrv.URL + "/",
			IPProviders: []IPProvider{{Name: "cloudflare", URL: ipSrv.URL, Kind: "cloudflare"}},
			DialContext: localTestDialContext,
		})
		if res.OK || res.NodeStatus != "abnormal" || !res.GoogleRedirectedHK || res.GoogleError != "" {
			t.Fatalf("expected abnormal HK detection on final hop, got %+v", res)
		}
		if res.GoogleFinalURL != "https://www.google.com.hk/?gfe_rd=cr" || len(res.GoogleRedirectChain) != maxGoogleRedirects {
			t.Fatalf("unexpected final HK redirect state: %+v", res)
		}
	})
}

func TestCheckProxyNodeRejectsInvalidExitIP(t *testing.T) {
	gSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer gSrv.Close()

	badWho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"unknown","success":true,"country":"US","country_code":"US"}`))
	}))
	defer badWho.Close()

	badInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"N/A","country":"US"}`))
	}))
	defer badInfo.Close()

	badAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","query":"0.0.0.0","country":"US","countryCode":"US"}`))
	}))
	defer badAPI.Close()

	badCF := newCFTraceServer(t, "::", "US")
	defer badCF.Close()

	okCF := newCFTraceServer(t, "198.51.100.88", "US")
	defer okCF.Close()

	t.Run("falls back past invalid IPs to valid provider", func(t *testing.T) {
		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
			Timeout:   3 * time.Second,
			GoogleURL: gSrv.URL + "/",
			IPProviders: []IPProvider{
				{Name: "ipwho.is", URL: badWho.URL, Kind: "ipwho"},
				{Name: "ipinfo.io", URL: badInfo.URL, Kind: "ipinfo"},
				{Name: "ip-api.com", URL: badAPI.URL, Kind: "ipapi"},
				{Name: "cloudflare-bad", URL: badCF.URL, Kind: "cloudflare"},
				{Name: "cloudflare-ok", URL: okCF.URL, Kind: "cloudflare"},
			},
			DialContext: localTestDialContext,
		})
		if !res.OK || res.ExitIP != "198.51.100.88" || res.IPSource != "cloudflare-ok" || res.IPError != "" {
			t.Fatalf("expected fallback to valid cloudflare provider, got %+v", res)
		}
	})

	t.Run("all providers return invalid IPs", func(t *testing.T) {
		res := CheckProxyNodeWithOptions(context.Background(), config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7890"}, NodeCheckOptions{
			Timeout:   3 * time.Second,
			GoogleURL: gSrv.URL + "/",
			IPProviders: []IPProvider{
				{Name: "ipwho.is", URL: badWho.URL, Kind: "ipwho"},
				{Name: "ipinfo.io", URL: badInfo.URL, Kind: "ipinfo"},
				{Name: "ip-api.com", URL: badAPI.URL, Kind: "ipapi"},
				{Name: "cloudflare", URL: badCF.URL, Kind: "cloudflare"},
			},
			DialContext: localTestDialContext,
		})
		if res.ExitIP != "" || res.IPSource != "" || res.IPError == "" {
			t.Fatalf("expected empty ExitIP and non-empty IPError when all providers return invalid IPs, got %+v", res)
		}
	})

	t.Run("validateExitIP edge cases", func(t *testing.T) {
		validCases := []struct {
			in   string
			want string
		}{
			{"203.0.113.10", "203.0.113.10"},
			{" 198.51.100.1 ", "198.51.100.1"},
			{"::ffff:203.0.113.10", "203.0.113.10"},
			{"2001:db8::1", "2001:db8::1"},
		}
		for _, tc := range validCases {
			got, err := validateExitIP(tc.in)
			if err != nil || got != tc.want {
				t.Errorf("validateExitIP(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
			}
		}

		invalidCases := []string{
			"",
			"   ",
			"unknown",
			"N/A",
			"error",
			"<html><body>blocked</body></html>",
			"0.0.0.0",
			"::",
			"::ffff:0.0.0.0",
			"224.0.0.1",
			"ff02::1",
			"fe80::1%eth0",
		}
		for _, in := range invalidCases {
			if got, err := validateExitIP(in); err == nil {
				t.Errorf("validateExitIP(%q) = (%q, nil), want error", in, got)
			}
		}
	})
}
