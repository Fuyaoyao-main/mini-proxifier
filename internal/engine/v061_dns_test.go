package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func v061EncodeDNSName(name string) []byte {
	var out []byte
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed != "" {
		for _, label := range strings.Split(trimmed, ".") {
			out = append(out, byte(len(label)))
			out = append(out, []byte(label)...)
		}
	}
	out = append(out, 0x00)
	return out
}

func v061BuildDNSQuery(
	txID uint16,
	qname string,
	qtype, qclass uint16,
	opcode uint8,
	rd, ad, cd bool,
	optRecords ...struct {
		doBit bool
		rdata []byte
	},
) []byte {
	var flags uint16
	flags |= uint16(opcode&0x0F) << 11
	if rd {
		flags |= 0x0100
	}
	if ad {
		flags |= 0x0020
	}
	if cd {
		flags |= 0x0010
	}

	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(optRecords)))

	pkt := append(hdr, v061EncodeDNSName(qname)...)
	qtail := make([]byte, 4)
	binary.BigEndian.PutUint16(qtail[0:2], qtype)
	binary.BigEndian.PutUint16(qtail[2:4], qclass)
	pkt = append(pkt, qtail...)

	for _, opt := range optRecords {
		// Root name (0x00) + TYPE=41 + UDP size=4096 + TTL (DO bit 0x8000) + RDLEN + RDATA.
		var ttl uint32
		if opt.doBit {
			ttl = 0x00008000
		}
		rr := make([]byte, 11+len(opt.rdata))
		rr[0] = 0x00
		binary.BigEndian.PutUint16(rr[1:3], 41)
		binary.BigEndian.PutUint16(rr[3:5], 4096)
		binary.BigEndian.PutUint32(rr[5:9], ttl)
		binary.BigEndian.PutUint16(rr[9:11], uint16(len(opt.rdata)))
		copy(rr[11:], opt.rdata)
		pkt = append(pkt, rr...)
	}
	return pkt
}

func v061BuildDNSAResponse(txID uint16, qname string, opcode uint8, rd bool, ttl uint32, ip [4]byte) []byte {
	var flags uint16 = 0x8080 // QR=1, RA=1
	flags |= uint16(opcode&0x0F) << 11
	if rd {
		flags |= 0x0100
	}

	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[6:8], 1) // ANCOUNT=1

	pkt := append(hdr, v061EncodeDNSName(qname)...)
	qtail := make([]byte, 4)
	binary.BigEndian.PutUint16(qtail[0:2], 1) // A
	binary.BigEndian.PutUint16(qtail[2:4], 1) // IN
	pkt = append(pkt, qtail...)

	// Answer RR using compression pointer 0xC00C to Question name.
	ans := make([]byte, 16)
	ans[0] = 0xC0
	ans[1] = 0x0C
	binary.BigEndian.PutUint16(ans[2:4], 1) // A
	binary.BigEndian.PutUint16(ans[4:6], 1) // IN
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip[:])
	pkt = append(pkt, ans...)
	return pkt
}

func v061ExtractLastIPv4(resp []byte) [4]byte {
	var ip [4]byte
	if len(resp) >= 4 {
		copy(ip[:], resp[len(resp)-4:])
	}
	return ip
}

func TestV061DNSCacheAndFlightIsolateRDAndFlags(t *testing.T) {
	cache := NewDNSCache()
	const proxyKey = "proxy-a"
	const qname = "flags.example.test"

	// (a) RD=1 answer cached; RD=0 query parsed by ParseDNSQueryMeta MUST miss cache.
	qRD1 := v061BuildDNSQuery(0x1001, qname, 1, 1, 0, true, false, false)
	metaRD1, ok := ParseDNSQueryMeta(qRD1)
	if !ok || !metaRD1.FlagsSet || !metaRD1.RD || !metaRD1.IsRecursive() || !metaRD1.IsCacheableQuery() {
		t.Fatalf("expected RD=1 query to be cacheable, got ok=%v meta=%+v", ok, metaRD1)
	}
	respBase := v061BuildDNSAResponse(0x1001, qname, 0, true, 120, [4]byte{1, 1, 1, 10})
	cache.PutForQuery(cache.Generation(), proxyKey, metaRD1, respBase, 0)

	qRD0 := v061BuildDNSQuery(0x1002, qname, 1, 1, 0, false, false, false)
	metaRD0, ok := ParseDNSQueryMeta(qRD0)
	if !ok || !metaRD0.FlagsSet || metaRD0.RD || metaRD0.IsRecursive() || metaRD0.IsCacheableQuery() {
		t.Fatalf("expected RD=0 query to be non-cacheable, got ok=%v meta=%+v", ok, metaRD0)
	}
	if _, hit := cache.GetForQuery(proxyKey, metaRD0); hit {
		t.Fatal("RD=0 query must NOT hit RD=1 cache via GetForQuery")
	}
	if _, hit := cache.GetForQueryGen(cache.Generation(), proxyKey, metaRD0); hit {
		t.Fatal("RD=0 query must NOT hit RD=1 cache via GetForQueryGen")
	}

	// (b) RD=0 response passed to PutWithMeta / PutForQuery must NOT pollute RD=1 cache.
	respRD0 := v061BuildDNSAResponse(0x1003, qname, 0, false, 120, [4]byte{9, 9, 9, 9})
	cache.PutWithMeta(cache.Generation(), proxyKey, qname, 1, respRD0, 0)
	cache.PutForQuery(cache.Generation(), proxyKey, metaRD1, respRD0, 0)
	gotBase, hit := cache.GetForQuery(proxyKey, metaRD1)
	if !hit || v061ExtractLastIPv4(gotBase) != [4]byte{1, 1, 1, 10} {
		t.Fatalf("RD=0 response polluted RD=1 cache: hit=%v ip=%v", hit, v061ExtractLastIPv4(gotBase))
	}

	// (c) CD=1, AD=1, DO=1 must be strictly isolated in DNSCache and dnsFlightKey.
	qCD := v061BuildDNSQuery(0x2001, qname, 1, 1, 0, true, false, true)
	qAD := v061BuildDNSQuery(0x2002, qname, 1, 1, 0, true, true, false)
	qDO := v061BuildDNSQuery(0x2003, qname, 1, 1, 0, true, false, false, struct {
		doBit bool
		rdata []byte
	}{doBit: true})

	metaCD, okCD := ParseDNSQueryMeta(qCD)
	metaAD, okAD := ParseDNSQueryMeta(qAD)
	metaDO, okDO := ParseDNSQueryMeta(qDO)
	if !okCD || !metaCD.CD || metaCD.AD || metaCD.DO || !metaCD.IsCacheableQuery() {
		t.Fatalf("unexpected CD meta: ok=%v %+v", okCD, metaCD)
	}
	if !okAD || !metaAD.AD || metaAD.CD || metaAD.DO || !metaAD.IsCacheableQuery() {
		t.Fatalf("unexpected AD meta: ok=%v %+v", okAD, metaAD)
	}
	if !okDO || !metaDO.DO || metaDO.CD || metaDO.AD || metaDO.HasEDNSOptions || !metaDO.IsCacheableQuery() {
		t.Fatalf("unexpected DO meta: ok=%v %+v", okDO, metaDO)
	}

	// None of CD/AD/DO may hit the base entry before their own entries are stored.
	for name, m := range map[string]DNSQueryMeta{"CD": metaCD, "AD": metaAD, "DO": metaDO} {
		if _, h := cache.GetForQuery(proxyKey, m); h {
			t.Fatalf("%s=1 query unexpectedly hit base cache entry", name)
		}
	}

	cache.PutForQuery(cache.Generation(), proxyKey, metaCD, v061BuildDNSAResponse(0x2001, qname, 0, true, 120, [4]byte{2, 2, 2, 20}), 0)
	cache.PutForQuery(cache.Generation(), proxyKey, metaAD, v061BuildDNSAResponse(0x2002, qname, 0, true, 120, [4]byte{3, 3, 3, 30}), 0)
	cache.PutForQuery(cache.Generation(), proxyKey, metaDO, v061BuildDNSAResponse(0x2003, qname, 0, true, 120, [4]byte{4, 4, 4, 40}), 0)

	cases := []struct {
		label string
		meta  DNSQueryMeta
		want  [4]byte
	}{
		{"base", metaRD1, [4]byte{1, 1, 1, 10}},
		{"CD", metaCD, [4]byte{2, 2, 2, 20}},
		{"AD", metaAD, [4]byte{3, 3, 3, 30}},
		{"DO", metaDO, [4]byte{4, 4, 4, 40}},
	}
	seenFlightKeys := make(map[dnsFlightKey]string, len(cases))
	for _, tc := range cases {
		got, h := cache.GetForQuery(proxyKey, tc.meta)
		if !h || v061ExtractLastIPv4(got) != tc.want {
			t.Fatalf("cache lookup for %s: hit=%v gotIP=%v wantIP=%v", tc.label, h, v061ExtractLastIPv4(got), tc.want)
		}
		fk := makeDNSFlightKeyForMeta(1, proxyKey, tc.meta)
		if prev, dup := seenFlightKeys[fk]; dup {
			t.Fatalf("flight key collision between %s and %s: %+v", prev, tc.label, fk)
		}
		seenFlightKeys[fk] = tc.label
	}

	// (d) Opcode != 0 and custom EDNS options (e.g. ECS RDATA), multiple OPTs, or malformed Additional
	// must mark IsCacheableQuery() == false and bypass cache.
	qOpcode := v061BuildDNSQuery(0x3001, qname, 1, 1, 2, true, false, false) // STATUS
	metaOpcode, ok := ParseDNSQueryMeta(qOpcode)
	if !ok || metaOpcode.Opcode != 2 || metaOpcode.IsCacheableQuery() {
		t.Fatalf("expected Opcode!=0 query to be non-cacheable, got ok=%v meta=%+v", ok, metaOpcode)
	}
	if _, h := cache.GetForQuery(proxyKey, metaOpcode); h {
		t.Fatal("Opcode!=0 query must bypass cache")
	}

	qECS := v061BuildDNSQuery(0x3002, qname, 1, 1, 0, true, false, false, struct {
		doBit bool
		rdata []byte
	}{doBit: false, rdata: []byte{0x00, 0x08, 0x00, 0x04, 0x00, 0x01, 0x18, 0x00}})
	metaECS, ok := ParseDNSQueryMeta(qECS)
	if !ok || !metaECS.HasEDNSOptions || metaECS.IsCacheableQuery() {
		t.Fatalf("expected EDNS ECS query to set HasEDNSOptions=true and IsCacheableQuery=false, got ok=%v meta=%+v", ok, metaECS)
	}
	if _, h := cache.GetForQuery(proxyKey, metaECS); h {
		t.Fatal("EDNS ECS query must bypass cache")
	}

	qMultiOPT := v061BuildDNSQuery(0x3003, qname, 1, 1, 0, true, false, false,
		struct {
			doBit bool
			rdata []byte
		}{doBit: false},
		struct {
			doBit bool
			rdata []byte
		}{doBit: true},
	)
	metaMultiOPT, ok := ParseDNSQueryMeta(qMultiOPT)
	if !ok || !metaMultiOPT.HasEDNSOptions || metaMultiOPT.IsCacheableQuery() {
		t.Fatalf("expected multiple OPT RRs to be non-cacheable, got ok=%v meta=%+v", ok, metaMultiOPT)
	}

	// Truncated Additional section (declares ARCOUNT=1 without RR bytes).
	qTruncAR := bytes.Clone(qRD1)
	binary.BigEndian.PutUint16(qTruncAR[10:12], 1)
	metaTruncAR, ok := ParseDNSQueryMeta(qTruncAR)
	if !ok || !metaTruncAR.HasEDNSOptions || metaTruncAR.IsCacheableQuery() {
		t.Fatalf("expected malformed Additional section to set HasEDNSOptions=true, got ok=%v meta=%+v", ok, metaTruncAR)
	}

	// (e) Legacy struct literal without FlagsSet must still hit RD=1 cache for backward compatibility.
	legacyName := "example.test"
	cache.PutWithMeta(cache.Generation(), proxyKey, legacyName, 1, v061BuildDNSAResponse(0x0001, legacyName, 0, true, 120, [4]byte{5, 5, 5, 5}), 0)
	legacyMeta := DNSQueryMeta{TxID: 3, QName: legacyName, QType: 1, QClass: 1, QDCount: 1}
	if !legacyMeta.IsRecursive() || !legacyMeta.IsCacheableQuery() {
		t.Fatalf("legacy DNSQueryMeta literal must remain recursive and cacheable: %+v", legacyMeta)
	}
	gotLegacy, hit := cache.GetForQuery(proxyKey, legacyMeta)
	if !hit {
		t.Fatal("legacy DNSQueryMeta literal failed to hit RD=1 cache")
	}
	if binary.BigEndian.Uint16(gotLegacy[0:2]) != 3 {
		t.Fatalf("expected TxID rewritten to 3, got %d", binary.BigEndian.Uint16(gotLegacy[0:2]))
	}
	if v061ExtractLastIPv4(gotLegacy) != [4]byte{5, 5, 5, 5} {
		t.Fatalf("unexpected legacy cached IP: %v", v061ExtractLastIPv4(gotLegacy))
	}
}

func TestV061DNSCacheGenerationReadBarrier(t *testing.T) {
	cache := NewDNSCache()
	if cache.Generation() != 1 {
		t.Fatalf("expected initial generation 1, got %d", cache.Generation())
	}
	const proxyKey = "proxy-reload"

	oldMeta, ok := ParseDNSQueryMeta(v061BuildDNSQuery(0x4001, "old.reload.test", 1, 1, 0, true, false, false))
	if !ok {
		t.Fatal("failed to parse oldMeta")
	}
	newMeta, ok := ParseDNSQueryMeta(v061BuildDNSQuery(0x4002, "new.reload.test", 1, 1, 0, true, false, false))
	if !ok {
		t.Fatal("failed to parse newMeta")
	}
	staleMeta, ok := ParseDNSQueryMeta(v061BuildDNSQuery(0x4003, "stale.reload.test", 1, 1, 0, true, false, false))
	if !ok {
		t.Fatal("failed to parse staleMeta")
	}

	// (a) Write at gen=1; before ClearToGeneration(2), GetForQueryGen(2, ...) must miss.
	cache.PutForQuery(1, proxyKey, oldMeta, v061BuildDNSAResponse(0x4001, oldMeta.QName, 0, true, 120, [4]byte{10, 0, 0, 1}), 0)
	if _, hit := cache.GetForQueryGen(1, proxyKey, oldMeta); !hit {
		t.Fatal("expected gen=1 read to hit gen=1 entry")
	}
	if _, hit := cache.GetForQueryGen(2, proxyKey, oldMeta); hit {
		t.Fatal("expected gen=2 read barrier to miss gen=1 entry even before ClearToGeneration(2)")
	}

	// (b) Pre-write gen=2 entry before ClearToGeneration(2), then call ClearToGeneration(2):
	// gen=1 entry must be deleted while gen=2 entry is preserved and readable.
	cache.PutForQuery(2, proxyKey, newMeta, v061BuildDNSAResponse(0x4002, newMeta.QName, 0, true, 120, [4]byte{10, 0, 0, 2}), 0)
	if got, hit := cache.GetForQueryGen(2, proxyKey, newMeta); !hit || v061ExtractLastIPv4(got) != [4]byte{10, 0, 0, 2} {
		t.Fatalf("expected gen=2 pre-written entry to be readable before ClearToGeneration(2): hit=%v ip=%v", hit, v061ExtractLastIPv4(got))
	}

	cache.ClearToGeneration(2)
	if cache.Generation() != 2 {
		t.Fatalf("expected generation 2 after ClearToGeneration(2), got %d", cache.Generation())
	}
	if _, hit := cache.GetForQueryGen(1, proxyKey, oldMeta); hit {
		t.Fatal("expected gen=1 entry evicted after ClearToGeneration(2)")
	}
	if _, hit := cache.GetForQuery(proxyKey, oldMeta); hit {
		t.Fatal("expected gen=1 entry absent even for expectedGen=0 lookup after ClearToGeneration(2)")
	}
	if got, hit := cache.GetForQueryGen(2, proxyKey, newMeta); !hit || v061ExtractLastIPv4(got) != [4]byte{10, 0, 0, 2} {
		t.Fatalf("expected gen=2 entry preserved after ClearToGeneration(2): hit=%v ip=%v", hit, v061ExtractLastIPv4(got))
	}

	// (c) Stale gen=1 writes after ClearToGeneration(2) must be rejected.
	cache.PutForQuery(1, proxyKey, staleMeta, v061BuildDNSAResponse(0x4003, staleMeta.QName, 0, true, 120, [4]byte{10, 0, 0, 3}), 0)
	cache.PutWithMeta(1, proxyKey, staleMeta.QName, 1, v061BuildDNSAResponse(0x4003, staleMeta.QName, 0, true, 120, [4]byte{10, 0, 0, 3}), 0)
	if _, hit := cache.GetForQuery(proxyKey, staleMeta); hit {
		t.Fatal("stale gen=1 PutForQuery/PutWithMeta must be rejected after ClearToGeneration(2)")
	}
	if _, hit := cache.GetForQueryGen(2, proxyKey, staleMeta); hit {
		t.Fatal("stale gen=1 entry must not be visible to gen=2")
	}

	// Calling ClearToGeneration with nextGen <= current must still advance generation and evict old entries.
	cache.ClearToGeneration(2)
	if cache.Generation() != 3 {
		t.Fatalf("expected ClearToGeneration(2) at gen=2 to advance to gen=3, got %d", cache.Generation())
	}
	if _, hit := cache.GetForQueryGen(2, proxyKey, newMeta); hit {
		t.Fatal("expected gen=2 entry evicted after advancing to gen=3")
	}
}

func TestV061DoHFailoverPoliciesAndProbeReport(t *testing.T) {
	// NormalizeDoHFailoverPolicy checks.
	if got := NormalizeDoHFailoverPolicy(""); got != DoHFailoverSameProvider {
		t.Fatalf("empty policy should default to same_provider, got %q", got)
	}
	if got := NormalizeDoHFailoverPolicy("  OFF "); got != DoHFailoverOff {
		t.Fatalf("expected off, got %q", got)
	}
	if got := NormalizeDoHFailoverPolicy("PUBLIC"); got != DoHFailoverPublic {
		t.Fatalf("expected public, got %q", got)
	}
	if got := NormalizeDoHFailoverPolicy("unknown_value"); got != DoHFailoverSameProvider {
		t.Fatalf("unknown policy should default to same_provider, got %q", got)
	}

	// (a) Candidate selection under off / same_provider / public and private custom domains.
	cfURL := "https://cloudflare-dns.com/dns-query"
	if got := buildDoHCandidatesWithPolicy(cfURL, DoHFailoverOff); !slices.Equal(got, []string{cfURL}) {
		t.Fatalf("off policy mismatch: got %v", got)
	}

	cfSame := buildDoHCandidatesWithPolicy(cfURL, DoHFailoverSameProvider)
	if !slices.Contains(cfSame, "https://1.1.1.1/dns-query") {
		t.Fatalf("same_provider for Cloudflare must include 1.1.1.1, got %v", cfSame)
	}
	if slices.Contains(cfSame, "https://dns.google/dns-query") {
		t.Fatalf("same_provider for Cloudflare must NOT include dns.google, got %v", cfSame)
	}

	cfPub := buildDoHCandidatesWithPolicy(cfURL, DoHFailoverPublic)
	if !slices.Contains(cfPub, "https://1.1.1.1/dns-query") || !slices.Contains(cfPub, "https://dns.google/dns-query") {
		t.Fatalf("public policy for Cloudflare must include both 1.1.1.1 and dns.google, got %v", cfPub)
	}

	privURL := "https://doh.corp.internal/dns-query"
	for _, policy := range []string{DoHFailoverOff, DoHFailoverSameProvider, DoHFailoverPublic} {
		if got := buildDoHCandidatesWithPolicy(privURL, policy); !slices.Equal(got, []string{privURL}) {
			t.Fatalf("private DoH URL under policy %q leaked external candidates: %v", policy, got)
		}
	}

	// (b) FormatDoHProbeReport: primary healthy vs degraded failover vs all failed.
	okReport := FormatDoHProbeReport("local_socks5", "127.0.0.1:7892", DoHQueryOutcome{
		PrimaryHost:   "cloudflare-dns.com",
		PrimaryOK:     true,
		ActualHost:    "cloudflare-dns.com",
		ActualURL:     cfURL,
		FailoverCount: 0,
		UsedFallback:  false,
		TotalDuration: 42 * time.Millisecond,
	}, nil)
	for _, want := range []string{
		"[READY]",
		`via "local_socks5" (127.0.0.1:7892) OK:`,
		"primary=cloudflare-dns.com (available=true)",
		"endpoint=cloudflare-dns.com",
		"failovers=0",
		"total=42ms",
	} {
		if !strings.Contains(okReport, want) {
			t.Fatalf("healthy probe report missing %q: %s", want, okReport)
		}
	}

	degradedReport := FormatDoHProbeReport("local_socks5", "127.0.0.1:7892", DoHQueryOutcome{
		PrimaryHost:   "cloudflare-dns.com",
		PrimaryOK:     false,
		PrimaryErr:    "context deadline exceeded",
		ActualHost:    "1.1.1.1",
		ActualURL:     "https://1.1.1.1/dns-query",
		FailoverCount: 1,
		UsedFallback:  true,
		TotalDuration: 3150 * time.Millisecond,
	}, nil)
	for _, want := range []string{
		"[WARN]",
		"DEGRADED",
		"primary=cloudflare-dns.com (available=false",
		"actual_endpoint=1.1.1.1",
		"failovers=1",
		"total=3150ms",
	} {
		if !strings.Contains(degradedReport, want) {
			t.Fatalf("degraded probe report missing %q: %s", want, degradedReport)
		}
	}
	if strings.Contains(degradedReport, "to cloudflare-dns.com OK") || strings.Contains(degradedReport, "[READY]") {
		t.Fatalf("degraded probe report must never falsely claim primary OK or READY: %s", degradedReport)
	}

	cooldownReport := FormatDoHProbeReport("local_socks5", "127.0.0.1:7892", DoHQueryOutcome{
		PrimaryHost:       "cloudflare-dns.com",
		PrimaryOK:         false,
		PrimaryInCooldown: true,
		ActualHost:        "1.1.1.1",
		FailoverCount:     1,
		UsedFallback:      true,
		TotalDuration:     85 * time.Millisecond,
	}, nil)
	if !strings.Contains(cooldownReport, "reason=in_cooldown") || !strings.Contains(cooldownReport, "DEGRADED") {
		t.Fatalf("cooldown degraded report unexpected: %s", cooldownReport)
	}

	failedReport := FormatDoHProbeReport("local_socks5", "127.0.0.1:7892", DoHQueryOutcome{
		PrimaryHost:   "cloudflare-dns.com",
		PrimaryOK:     false,
		FailoverCount: 2,
		TotalDuration: 6000 * time.Millisecond,
	}, errors.New("all endpoints timed out"))
	for _, want := range []string{
		"[WARN]",
		"FAILED",
		"primary=cloudflare-dns.com (available=false)",
		"failovers=2",
		"total=6000ms",
		"err=all endpoints timed out",
	} {
		if !strings.Contains(failedReport, want) {
			t.Fatalf("failed probe report missing %q: %s", want, failedReport)
		}
	}
}
