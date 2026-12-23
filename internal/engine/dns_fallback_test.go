package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mini-proxifier/internal/config"
)

func TestBuildDoHCandidatesPublicVsCustom(t *testing.T) {
	// Default policy is same_provider: Cloudflare stays within Cloudflare (no dns.google).
	cfSame := buildDoHCandidates("https://cloudflare-dns.com/dns-query")
	wantCFSame := []string{
		"https://cloudflare-dns.com/dns-query",
		"https://1.1.1.1/dns-query",
		"https://1.0.0.1/dns-query",
	}
	if !reflect.DeepEqual(cfSame, wantCFSame) {
		t.Fatalf("cloudflare same_provider candidates mismatch: got %v want %v", cfSame, wantCFSame)
	}

	// Off policy: primary only.
	cfOff := buildDoHCandidatesWithPolicy("https://cloudflare-dns.com/dns-query", DoHFailoverOff)
	wantCFOff := []string{"https://cloudflare-dns.com/dns-query"}
	if !reflect.DeepEqual(cfOff, wantCFOff) {
		t.Fatalf("cloudflare off candidates mismatch: got %v want %v", cfOff, wantCFOff)
	}

	// Public policy: allows cross-provider failover to dns.google.
	cfPub := buildDoHCandidatesWithPolicy("https://cloudflare-dns.com/dns-query", DoHFailoverPublic)
	wantCFPub := []string{
		"https://cloudflare-dns.com/dns-query",
		"https://1.1.1.1/dns-query",
		"https://1.0.0.1/dns-query",
		"https://dns.google/dns-query",
	}
	if !reflect.DeepEqual(cfPub, wantCFPub) {
		t.Fatalf("cloudflare public candidates mismatch: got %v want %v", cfPub, wantCFPub)
	}

	// Google under same_provider stays within Google (no Cloudflare).
	gSame := buildDoHCandidates("https://dns.google/dns-query")
	wantGSame := []string{
		"https://dns.google/dns-query",
		"https://8.8.8.8/dns-query",
		"https://8.8.4.4/dns-query",
	}
	if !reflect.DeepEqual(gSame, wantGSame) {
		t.Fatalf("dns.google same_provider candidates mismatch: got %v want %v", gSame, wantGSame)
	}

	// Google under public allows cross-provider failover to Cloudflare.
	gPub := buildDoHCandidatesWithPolicy("https://dns.google/dns-query", DoHFailoverPublic)
	wantGPub := []string{
		"https://dns.google/dns-query",
		"https://8.8.8.8/dns-query",
		"https://8.8.4.4/dns-query",
		"https://cloudflare-dns.com/dns-query",
		"https://1.1.1.1/dns-query",
	}
	if !reflect.DeepEqual(gPub, wantGPub) {
		t.Fatalf("dns.google public candidates mismatch: got %v want %v", gPub, wantGPub)
	}

	// Custom/private DoH URLs must NEVER append third-party public fallbacks under any policy.
	wantCustom := []string{"https://dns.corp.internal/dns-query"}
	for _, policy := range []string{DoHFailoverOff, DoHFailoverSameProvider, DoHFailoverPublic} {
		custom := buildDoHCandidatesWithPolicy("https://dns.corp.internal/dns-query", policy)
		if !reflect.DeepEqual(custom, wantCustom) {
			t.Fatalf("custom DoH URL under policy %q must NOT append public fallbacks: got %v", policy, custom)
		}
	}
}

func TestDoHEndpointHealthCooldownAndOrdering(t *testing.T) {
	h := newDoHEndpointHealth()
	base := time.Now()
	cands := []string{
		"https://cloudflare-dns.com/dns-query",
		"https://1.1.1.1/dns-query",
		"https://dns.google/dns-query",
	}

	// Non-failover error (e.g. HTTP 400) must not degrade endpoint.
	h.RecordFailure("p1", cands[0], base, errors.New("doh http status 400 Bad Request"))
	if got := h.OrderCandidates("p1", cands, base); got[0] != cands[0] {
		t.Fatalf("expected HTTP 400 not to cool down primary, got %v", got)
	}

	// Transport timeout puts primary in 15s cooldown -> 1.1.1.1 moves first.
	h.RecordFailure("p1", cands[0], base, context.DeadlineExceeded)
	if got := h.OrderCandidates("p1", cands, base.Add(time.Second)); got[0] != cands[1] || got[2] != cands[0] {
		t.Fatalf("expected healthy backups first, got %v", got)
	}

	// If all are cooling, pick the one whose cooldown expires earliest.
	h.RecordFailure("p1", cands[1], base.Add(5*time.Second), context.DeadlineExceeded)
	h.RecordFailure("p1", cands[2], base.Add(6*time.Second), context.DeadlineExceeded)
	if got := h.OrderCandidates("p1", cands, base.Add(7*time.Second)); got[0] != cands[0] {
		t.Fatalf("expected earliest-expiring endpoint first when all cooling, got %v", got)
	}

	// Success clears cooldown immediately.
	h.RecordSuccess("p1", cands[0])
	if got := h.OrderCandidates("p1", cands, base.Add(8*time.Second)); got[0] != cands[0] {
		t.Fatalf("expected primary restored after success, got %v", got)
	}
}

func TestDoHClientPoolIsolatesEndpoints(t *testing.T) {
	pool := NewDoHClientPool()
	var created atomic.Int32
	pool.newClientFn = func(config.ProxyConfig) *http.Client {
		created.Add(1)
		return &http.Client{Transport: &http.Transport{}}
	}
	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7892"}

	cCF := pool.ClientForEndpoint(proxy, "https://cloudflare-dns.com/dns-query")
	cIP := pool.ClientForEndpoint(proxy, "https://1.1.1.1/dns-query")
	if cCF == cIP {
		t.Fatal("expected distinct pooled clients per DoH host")
	}

	if !pool.ResetEndpointOnError(proxy, "https://cloudflare-dns.com/dns-query", cCF, context.DeadlineExceeded) {
		t.Fatal("expected reset on cloudflare-dns.com timeout")
	}
	if pool.ClientForEndpoint(proxy, "https://1.1.1.1/dns-query") != cIP {
		t.Fatal("resetting cloudflare-dns.com must NOT evict healthy 1.1.1.1 client")
	}
	if pool.ClientForEndpoint(proxy, "https://cloudflare-dns.com/dns-query") == cCF {
		t.Fatal("expected new client for cloudflare-dns.com after reset")
	}
}

func TestQueryDoHWithRecoveryFailsOverAndCoolsDownPrimary(t *testing.T) {
	eng := New(config.DefaultConfig())
	var mu sync.Mutex
	var visited []string

	eng.dohPool.newClientFn = func(config.ProxyConfig) *http.Client {
		return &http.Client{
			Transport: reviewCustomTransport{fn: func(req *http.Request) (*http.Response, error) {
				host := strings.ToLower(req.URL.Hostname())
				mu.Lock()
				visited = append(visited, host)
				mu.Unlock()
				if host == "cloudflare-dns.com" {
					return nil, context.DeadlineExceeded
				}
				body, _ := io.ReadAll(req.Body)
				ans := append([]byte(nil), body...)
				ans[2] |= 0x80
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
					Body:       io.NopCloser(bytes.NewReader(ans)),
				}, nil
			}},
		}
	}

	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7892"}
	q1 := buildTestDNSQuery(0x1234, "www.google.com", 1)
	resp1, _, err := eng.queryDoHWithRecovery(context.Background(), proxy, "https://cloudflare-dns.com/dns-query", q1, 6*time.Second)
	if err != nil {
		t.Fatalf("expected failover to backup DoH to succeed, got %v", err)
	}
	if binary.BigEndian.Uint16(resp1[0:2]) != 0x1234 {
		t.Fatalf("unexpected TxID in failover response: %x", resp1[:2])
	}

	// Second query must skip degraded cloudflare-dns.com and go directly to 1.1.1.1.
	q2 := buildTestDNSQuery(0x5678, "github.com", 1)
	resp2, _, err := eng.queryDoHWithRecovery(context.Background(), proxy, "https://cloudflare-dns.com/dns-query", q2, 6*time.Second)
	if err != nil {
		t.Fatalf("expected second query via healthy backup to succeed, got %v", err)
	}
	if binary.BigEndian.Uint16(resp2[0:2]) != 0x5678 {
		t.Fatalf("unexpected TxID in second response: %x", resp2[:2])
	}

	mu.Lock()
	got := append([]string(nil), visited...)
	mu.Unlock()
	want := []string{"cloudflare-dns.com", "1.1.1.1", "1.1.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected DoH request sequence: got %v want %v", got, want)
	}
}

func TestQueryDoHWithRecoveryDoesNotFailoverOnBadStatus400(t *testing.T) {
	eng := New(config.DefaultConfig())
	var attempts atomic.Int32
	eng.dohPool.newClientFn = func(config.ProxyConfig) *http.Client {
		return &http.Client{
			Transport: reviewCustomTransport{fn: func(*http.Request) (*http.Response, error) {
				attempts.Add(1)
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Status:     "400 Bad Request",
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("bad")),
				}, nil
			}},
		}
	}

	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7892"}
	q := buildTestDNSQuery(0x9999, "bad.test", 1)
	if _, _, err := eng.queryDoHWithRecovery(context.Background(), proxy, "https://cloudflare-dns.com/dns-query", q, 6*time.Second); err == nil {
		t.Fatal("expected HTTP 400 error")
	}
	if attempts.Load() != 1 {
		t.Fatalf("HTTP 400 must not fail over to other DoH servers, got attempts=%d", attempts.Load())
	}
}

func TestDefaultSystemDNSDirectDomainsIncludesProxyBootstrapResolvers(t *testing.T) {
	cfg := config.DefaultConfig()
	for _, dom := range []string{"doh.pub", "dot.pub", "dns.pub", "alidns.com", "dns.alidns.com"} {
		if !cfg.ShouldDirectSystemDNS(dom) {
			t.Fatalf("expected %q to stay direct in split system DNS mode to prevent proxy bootstrap deadlocks", dom)
		}
	}
}

func TestProbeUpstreamsAsyncRunsDoHProbeOnlyWhenReachable(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SystemDNSMode = config.SystemDNSSplit
	cfg.SystemDNSProxy = "local_socks5"
	cfg.Proxies = map[string]config.ProxyConfig{
		"local_socks5": {Type: "socks5", Address: "127.0.0.1:7892"},
	}

	eng := New(cfg)
	var dohProbed atomic.Int32
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return nil }
	eng.dohProbeFn = func(context.Context, config.ProxyConfig, string, time.Duration) (time.Duration, error) {
		dohProbed.Add(1)
		return 120 * time.Millisecond, nil
	}
	eng.probeUpstreamsAsync(context.Background(), cfg)
	if dohProbed.Load() != 1 {
		t.Fatalf("expected DoH probe to run once when TCP proxy is reachable, got %d", dohProbed.Load())
	}

	dohProbed.Store(0)
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return errors.New("refused") }
	eng.probeUpstreamsAsync(context.Background(), cfg)
	if dohProbed.Load() != 0 {
		t.Fatalf("expected DoH probe to be skipped when TCP proxy is unreachable, got %d", dohProbed.Load())
	}
}
