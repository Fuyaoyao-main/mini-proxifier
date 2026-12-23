package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mini-proxifier/internal/config"
)

func TestV061DoHStartupProbeReportsDegradedNotPrimaryOK(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SystemDNSMode = config.SystemDNSSplit
	cfg.SystemDNSProxy = "local_socks5"
	cfg.DNSUpstream = "https://cloudflare-dns.com/dns-query"
	cfg.DoHFailoverPolicy = config.DoHFailoverSameProvider
	cfg.Proxies = map[string]config.ProxyConfig{
		"local_socks5": {Type: "socks5", Address: "127.0.0.1:7892"},
	}

	eng := New(cfg)
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return nil }
	eng.dohPool.newClientFn = func(config.ProxyConfig) *http.Client {
		return &http.Client{
			Transport: reviewCustomTransport{fn: func(req *http.Request) (*http.Response, error) {
				if strings.EqualFold(req.URL.Hostname(), "cloudflare-dns.com") {
					return nil, context.DeadlineExceeded
				}
				q, _ := io.ReadAll(req.Body)
				ans := append([]byte(nil), q...)
				ans[2] |= 0x80
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
					Body:       io.NopCloser(bytes.NewReader(ans)),
				}, nil
			}},
		}
	}

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	eng.probeUpstreamsAsync(context.Background(), cfg)
	logs := logBuf.String()

	if strings.Contains(logs, "[READY]") || strings.Contains(logs, "to cloudflare-dns.com OK") {
		t.Fatalf("startup probe falsely logged primary OK/READY after failover:\n%s", logs)
	}
	for _, want := range []string{
		"[WARN]",
		"DEGRADED",
		"primary=cloudflare-dns.com (available=false",
		"actual_endpoint=1.1.1.1",
		"failovers=1",
		"total=",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("startup probe log missing %q:\n%s", want, logs)
		}
	}
}

func TestV061DoHFailoverPolicyControlsBackupProviders(t *testing.T) {
	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:7892"}
	q := buildTestDNSQuery(0x2121, "policy.example.test", 1)

	runPolicy := func(policy string, failHosts map[string]bool) ([]string, DoHQueryOutcome, error) {
		cfg := config.DefaultConfig()
		cfg.DoHFailoverPolicy = policy
		eng := New(cfg)
		var mu sync.Mutex
		var visited []string
		eng.dohPool.newClientFn = func(config.ProxyConfig) *http.Client {
			return &http.Client{
				Transport: reviewCustomTransport{fn: func(req *http.Request) (*http.Response, error) {
					host := strings.ToLower(req.URL.Hostname())
					mu.Lock()
					visited = append(visited, host)
					mu.Unlock()
					if failHosts[host] {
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
		_, _, out, err := eng.queryDoHWithRecoveryOutcome(
			context.Background(), proxy, "https://cloudflare-dns.com/dns-query", policy, q, 6*time.Second,
		)
		return visited, out, err
	}

	// 1. policy=off -> never touches 1.1.1.1 or dns.google.
	visitedOff, _, errOff := runPolicy(config.DoHFailoverOff, map[string]bool{"cloudflare-dns.com": true})
	if errOff == nil {
		t.Fatal("expected error under policy=off when primary times out")
	}
	if len(visitedOff) != 1 || visitedOff[0] != "cloudflare-dns.com" {
		t.Fatalf("policy=off unexpectedly contacted backups: %v", visitedOff)
	}

	// 2. policy=same_provider -> tries Cloudflare 1.1.1.1 and 1.0.0.1, NEVER contacts dns.google.
	visitedSame, _, errSame := runPolicy(config.DoHFailoverSameProvider, map[string]bool{
		"cloudflare-dns.com": true,
		"1.1.1.1":            true,
		"1.0.0.1":            true,
	})
	if errSame == nil {
		t.Fatal("expected error when all Cloudflare endpoints time out under same_provider")
	}
	for _, h := range visitedSame {
		if h == "dns.google" {
			t.Fatalf("same_provider leaked query to third-party dns.google: %v", visitedSame)
		}
	}

	// 3. policy=public -> succeeds via dns.google when Cloudflare endpoints fail.
	visitedPub, outPub, errPub := runPolicy(config.DoHFailoverPublic, map[string]bool{
		"cloudflare-dns.com": true,
		"1.1.1.1":            true,
		"1.0.0.1":            true,
	})
	if errPub != nil {
		t.Fatalf("expected policy=public to succeed via dns.google, got err=%v visited=%v", errPub, visitedPub)
	}
	if outPub.ActualHost != "dns.google" || !outPub.UsedFallback || outPub.PrimaryOK || outPub.FailoverCount < 1 {
		t.Fatalf("unexpected public failover outcome: %+v", outPub)
	}
}

func TestV061ProbeUpstreamsDistinctCredentialsSameAddress(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SystemDNSMode = config.SystemDNSOff
	cfg.Proxies = map[string]config.ProxyConfig{
		"node_user_a":      {Type: "socks5", Address: "127.0.0.1:7890", Username: "alice", Password: "p1"},
		"node_user_b":      {Type: "socks5", Address: "127.0.0.1:7890", Username: "bob", Password: "p2"},
		"node_user_a_dup":  {Type: "socks5", Address: "127.0.0.1:7890", Username: "alice", Password: "p1"},
		"node_http_sameip": {Type: "http", Address: "127.0.0.1:7890", Username: "alice", Password: "p1"},
	}
	cfg.Rules = []config.Rule{
		{Name: "R1", Processes: []string{"a.exe"}, Action: config.ActionProxy, Proxy: "node_user_a"},
		{Name: "R2", Processes: []string{"b.exe"}, Action: config.ActionProxy, Proxy: "node_user_b"},
		{Name: "R3", Processes: []string{"c.exe"}, Action: config.ActionProxy, Proxy: "node_user_a_dup"},
		{Name: "R4", Processes: []string{"d.exe"}, Action: config.ActionProxy, Proxy: "node_http_sameip"},
	}

	eng := New(cfg)
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return nil }
	var mu sync.Mutex
	probed := make(map[string]int)
	eng.dohProbeFn = func(_ context.Context, p config.ProxyConfig, _ string, _ time.Duration) (time.Duration, error) {
		mu.Lock()
		probed[dohPoolKey(p)]++
		mu.Unlock()
		return 10 * time.Millisecond, nil
	}

	eng.probeUpstreamsAsync(context.Background(), cfg)

	if len(probed) != 3 {
		t.Fatalf("expected 3 unique upstream identities probed (alice socks5, bob socks5, alice http), got %d: %v", len(probed), probed)
	}
	for _, wantKey := range []string{
		dohPoolKey(cfg.Proxies["node_user_a"]),
		dohPoolKey(cfg.Proxies["node_user_b"]),
		dohPoolKey(cfg.Proxies["node_http_sameip"]),
	} {
		if probed[wantKey] != 1 {
			t.Fatalf("expected identity %q probed exactly once, got %d", wantKey, probed[wantKey])
		}
	}
}

func TestV061HotReloadNeverReadsPreReloadDNSCacheWindow(t *testing.T) {
	cfg1 := config.DefaultConfig()
	cfg1.DNSUpstream = "192.0.2.53:53"
	cfg1.SystemDNSProxy = "p"
	cfg1.Proxies = map[string]config.ProxyConfig{
		"p": {Type: "socks5", Address: "192.0.2.10:7890"},
	}
	cfg1.Rules = []config.Rule{}
	cfg1.DefaultAction = config.ActionProxy
	cfg1.DefaultProxy = "p"
	if err := cfg1.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	eng := New(cfg1)

	q := v061BuildDNSQuery(0x3333, "reload-race.example.test", 1, 1, 0, true, false, false)
	meta, ok := ParseDNSQueryMeta(q)
	if !ok {
		t.Fatal("failed to parse query")
	}

	// Populate gen=1 cache with old proxy answer (1.1.1.1).
	st1 := eng.currentState()
	eng.dnsCache.PutForQuery(st1.dnsGen, "p", meta, v061BuildDNSAResponse(0x3333, meta.QName, 0, true, 120, [4]byte{1, 1, 1, 1}), 0)
	if _, hit := eng.dnsCache.GetForQueryGen(st1.dnsGen, "p", meta); !hit {
		t.Fatal("expected hit on gen=1 before reload")
	}

	// Simulate the exact race window: new engineState (cfg2, dnsGen=2) is ALREADY published
	// BEFORE ClearToGeneration(2) finishes running.
	cfg2 := cfg1.Clone()
	p2 := cfg2.Proxies["p"]
	p2.Address = "192.0.2.20:7890"
	cfg2.Proxies["p"] = p2
	eng.statePtr.Store(&engineState{cfg: cfg2, dnsGen: st1.dnsGen + 1})

	// A reader observing the new state MUST miss the old gen=1 cache entry!
	st2 := eng.currentState()
	if st2.cfg.Proxies["p"].Address != "192.0.2.20:7890" {
		t.Fatalf("unexpected cfg2 proxy addr: %q", st2.cfg.Proxies["p"].Address)
	}
	if _, hit := eng.dnsCache.GetForQueryGen(st2.dnsGen, "p", meta); hit {
		t.Fatal("new config state read stale pre-reload DNS cache entry before ClearToGeneration completed")
	}

	// Writing a valid gen=2 answer BEFORE ClearToGeneration(2) must not be clobbered by a late gen=1 writer.
	eng.dnsCache.PutForQuery(st2.dnsGen, "p", meta, v061BuildDNSAResponse(0x3333, meta.QName, 0, true, 120, [4]byte{2, 2, 2, 2}), 0)
	eng.dnsCache.PutForQuery(st1.dnsGen, "p", meta, v061BuildDNSAResponse(0x3333, meta.QName, 0, true, 120, [4]byte{9, 9, 9, 9}), 0)
	eng.dnsCache.ClearToGeneration(st2.dnsGen)

	got, hit := eng.dnsCache.GetForQueryGen(st2.dnsGen, "p", meta)
	if !hit || v061ExtractLastIPv4(got) != [4]byte{2, 2, 2, 2} {
		t.Fatalf("expected gen=2 answer 2.2.2.2 preserved, got hit=%v ip=%v", hit, v061ExtractLastIPv4(got))
	}
}

func TestV061TCPDNSStreamRD0BypassesRD1Cache(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DNSUpstream = "192.0.2.53:53"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	eng := New(cfg)

	var upstreamCalls atomic.Int32
	var seenRD []bool
	var mu sync.Mutex

	dialProxy := func(ctx context.Context, _ config.ProxyConfig, _ string, _ uint16) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(2 * time.Second))
			var lb [2]byte
			if _, err := io.ReadFull(b, lb[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(b, q); err != nil {
				return
			}
			rd := (q[2] & 0x01) != 0
			upstreamCalls.Add(1)
			mu.Lock()
			seenRD = append(seenRD, rd)
			mu.Unlock()

			ip := [4]byte{198, 51, 100, 1}
			if !rd {
				ip = [4]byte{198, 51, 100, 2}
			}
			resp := v061BuildDNSAResponse(binary.BigEndian.Uint16(q[0:2]), "rd-test.example.test", 0, rd, 120, ip)
			binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
			_, _ = b.Write(append(lb[:], resp...))
		}()
		return a, nil
	}

	client, server := net.Pipe()
	done := make(chan struct{})
	defer func() {
		_ = client.Close()
		_ = server.Close()
		<-done
	}()

	entry := NATEntry{
		ProxyKey:    "local_socks5",
		Proxy:       cfg.Proxies["local_socks5"],
		OrigDstPort: 53,
	}
	go func() {
		defer close(done)
		eng.serveTCPDNSStream(context.Background(), cfg, entry, server, nil, dialProxy, nil)
	}()

	exchange := func(q []byte) []byte {
		t.Helper()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		if _, err := client.Write(append(frame, q...)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, frame); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, binary.BigEndian.Uint16(frame))
		if _, err := io.ReadFull(client, resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. First query with RD=1 populates cache.
	r1 := exchange(v061BuildDNSQuery(0x5001, "rd-test.example.test", 1, 1, 0, true, false, false))
	if v061ExtractLastIPv4(r1) != [4]byte{198, 51, 100, 1} || (r1[2]&0x01) == 0 {
		t.Fatalf("unexpected RD=1 response: ip=%v flags=0x%02x", v061ExtractLastIPv4(r1), r1[2])
	}

	// 2. Second query with RD=0 MUST NOT hit the RD=1 cached answer!
	r2 := exchange(v061BuildDNSQuery(0x5002, "rd-test.example.test", 1, 1, 0, false, false, false))
	if v061ExtractLastIPv4(r2) != [4]byte{198, 51, 100, 2} || (r2[2]&0x01) != 0 {
		t.Fatalf("RD=0 query received RD=1 cached answer: ip=%v flags=0x%02x", v061ExtractLastIPv4(r2), r2[2])
	}

	// 3. Third query with RD=1 hits the original RD=1 cached answer (not polluted by RD=0).
	r3 := exchange(v061BuildDNSQuery(0x5003, "rd-test.example.test", 1, 1, 0, true, false, false))
	if v061ExtractLastIPv4(r3) != [4]byte{198, 51, 100, 1} {
		t.Fatalf("expected third RD=1 query to hit cache (198.51.100.1), got %v", v061ExtractLastIPv4(r3))
	}
	if upstreamCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 upstream calls (RD=1 + RD=0), got %d (seenRD=%v)", upstreamCalls.Load(), seenRD)
	}
}

func TestV061EngineNetworkLoopNATActiveConflictPreservesExistingFlow(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.RedirectPort = 0
	cfg.DefaultAction = config.ActionProxy
	cfg.DefaultProxy = "local_socks5"
	cfg.Rules = []config.Rule{}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	eng := New(cfg)
	clientIP := netip.MustParseAddr("192.168.1.10")
	dst1 := netip.MustParseAddr("198.51.100.1")
	dst2 := netip.MustParseAddr("198.51.100.2")
	key := NATKey{ClientIP: clientIP, ClientPort: 54321}

	// Active connection 1 on (clientIP:54321 -> dst1:443).
	gen1, ok := eng.nat.TryPut(key, NATEntry{OrigDstIP: dst1, OrigDstPort: 443, ProxyKey: "local_socks5"})
	if !ok || gen1 == 0 {
		t.Fatal("initial TryPut failed")
	}
	if _, ok := eng.nat.Claim(key, dst1); !ok {
		t.Fatal("Claim(dst1) failed")
	}

	// Second proxied connection to DIFFERENT destination dst2 succeeds and preserves dst1!
	gen2, ok := eng.nat.TryPut(key, NATEntry{OrigDstIP: dst2, OrigDstPort: 443, ProxyKey: "local_socks5"})
	if !ok || gen2 <= gen1 {
		t.Fatalf("expected TryPut(dst2) to coexist with active dst1: gen2=%d ok=%v", gen2, ok)
	}
	if rev1, ok := eng.nat.LookupReverse(clientIP, 54321, dst1, false); !ok || rev1.Gen != gen1 || !rev1.Active {
		t.Fatalf("active dst1 lost after second proxied connection Put: ok=%v rev=%+v", ok, rev1)
	}

	// Conflicting proxied connection to SAME destination dst1 on different port 8443 is refused!
	if gen3, ok := eng.nat.TryPut(key, NATEntry{OrigDstIP: dst1, OrigDstPort: 8443, ProxyKey: "local_socks5"}); ok || gen3 != 0 {
		t.Fatalf("expected TryPut(dst1:8443) refused while dst1:443 active: gen3=%d ok=%v", gen3, ok)
	}
	if rev1, ok := eng.nat.LookupReverse(clientIP, 54321, dst1, false); !ok || rev1.Gen != gen1 || rev1.OrigDstPort != 443 {
		t.Fatalf("active dst1:443 damaged after same-dest conflict: ok=%v rev=%+v", ok, rev1)
	}
}
