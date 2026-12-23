package engine

import (
	"encoding/binary"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsCacheMaxEntries = 2048
	dnsCacheMaxTTL     = 300 * time.Second
)

type dnsCacheKey struct {
	ProxyKey string
	QName    string
	QType    uint16
	CD       bool
	AD       bool
	DO       bool
}

type dnsCacheEntry struct {
	payload    []byte
	storedAt   time.Time
	expiresAt  time.Time
	ageSeconds uint32
	gen        uint64
}

// DNSCache is a bounded, concurrency-safe, RFC-compliant in-memory cache for proxied DNS responses.
// It honors zero-TTL records (never caching them), decrements remaining RR TTLs on every cache hit,
// accounts for DoH Age headers, computes negative TTL from SOA (RFC 2308 §5), isolates DNSSEC flags
// (CD/AD/DO), and tags writes with a generation counter so in-flight queries from before a config reload
// cannot pollute or be read by post-reload generations.
type DNSCache struct {
	gen     atomic.Uint64
	mu      sync.RWMutex
	entries map[dnsCacheKey]dnsCacheEntry
}

func NewDNSCache() *DNSCache {
	c := &DNSCache{
		entries: make(map[dnsCacheKey]dnsCacheEntry, 256),
	}
	c.gen.Store(1)
	return c
}

// Generation returns the current cache epoch; increments on every Clear() or ClearToGeneration().
func (c *DNSCache) Generation() uint64 {
	if c == nil {
		return 0
	}
	return c.gen.Load()
}

// GetForQuery returns a cached IN-class single-question response matching meta.
// Non-cacheable queries (RD=0, Opcode!=0, non-IN class, multi-question, custom EDNS options) always bypass the cache.
func (c *DNSCache) GetForQuery(proxyKey string, meta DNSQueryMeta) ([]byte, bool) {
	return c.GetForQueryGen(0, proxyKey, meta)
}

// GetForQueryGen returns a cached response matching meta and (when expectedGen != 0) strictly matching
// the requested cache generation barrier so a reloaded config never reads stale pre-reload entries.
func (c *DNSCache) GetForQueryGen(expectedGen uint64, proxyKey string, meta DNSQueryMeta) ([]byte, bool) {
	if c == nil || !meta.IsCacheableQuery() {
		return nil, false
	}
	key := dnsCacheKey{
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(meta.QName, ".")),
		QType:    meta.QType,
		CD:       meta.CD,
		AD:       meta.AD,
		DO:       meta.DO,
	}
	return c.getWithKey(expectedGen, key, meta.TxID)
}

func (c *DNSCache) Get(proxyKey, qname string, qtype, txID uint16) ([]byte, bool) {
	if c == nil || qname == "" {
		return nil, false
	}
	key := dnsCacheKey{
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(qname, ".")),
		QType:    qtype,
	}
	return c.getWithKey(0, key, txID)
}

func (c *DNSCache) getWithKey(expectedGen uint64, key dnsCacheKey, txID uint16) ([]byte, bool) {
	now := time.Now()
	c.mu.RLock()
	curGen := c.gen.Load()
	ent, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(ent.expiresAt) || len(ent.payload) < 12 {
		return nil, false
	}
	if expectedGen != 0 {
		if ent.gen != expectedGen || curGen > expectedGen {
			return nil, false
		}
	}

	elapsed := now.Sub(ent.storedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	elapsedSec := uint32(elapsed/time.Second) + ent.ageSeconds

	out := make([]byte, len(ent.payload))
	copy(out, ent.payload)
	if !decrementDNSTTLs(out, elapsedSec) {
		return nil, false
	}
	binary.BigEndian.PutUint16(out[0:2], txID)
	return out, true
}

func (c *DNSCache) Put(proxyKey, qname string, qtype uint16, resp []byte) {
	c.PutWithMeta(c.Generation(), proxyKey, qname, qtype, resp, 0)
}

// PutForQuery stores a validated recursive DNS response keyed by meta's QName/QType and CD/AD/DO flags.
// Allows pre-population for expectedGen >= current generation so entries survive ClearToGeneration(expectedGen).
func (c *DNSCache) PutForQuery(expectedGen uint64, proxyKey string, meta DNSQueryMeta, resp []byte, age time.Duration) {
	if c == nil || !meta.IsCacheableQuery() {
		return
	}
	key := dnsCacheKey{
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(meta.QName, ".")),
		QType:    meta.QType,
		CD:       meta.CD,
		AD:       meta.AD,
		DO:       meta.DO,
	}
	c.putWithKey(expectedGen, key, resp, age)
}

func (c *DNSCache) PutWithMeta(expectedGen uint64, proxyKey, qname string, qtype uint16, resp []byte, age time.Duration) {
	if c == nil || qname == "" {
		return
	}
	key := dnsCacheKey{
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(qname, ".")),
		QType:    qtype,
	}
	c.putWithKey(expectedGen, key, resp, age)
}

func (c *DNSCache) putWithKey(expectedGen uint64, key dnsCacheKey, resp []byte, age time.Duration) {
	if c == nil || key.QName == "" || len(resp) < 12 {
		return
	}
	if expectedGen != 0 && expectedGen < c.gen.Load() {
		return
	}
	// Only cache standard recursive responses (Opcode=0, RD=1) so non-recursive or non-standard
	// responses cannot pollute the recursive cache.
	if (resp[2]&0x78) != 0 || (resp[2]&0x01) == 0 {
		return
	}
	if err := ValidateDNSResponse(nil, resp); err != nil {
		return
	}
	// Only cache single-question IN-class queries to avoid unsafe reuse across exotic queries.
	qdCount := binary.BigEndian.Uint16(resp[4:6])
	if qdCount != 1 {
		return
	}
	respQName, qEnd, ok := parseDNSName(resp, 12)
	if !ok || qEnd+4 > len(resp) {
		return
	}
	respQType := binary.BigEndian.Uint16(resp[qEnd : qEnd+2])
	qClass := binary.BigEndian.Uint16(resp[qEnd+2 : qEnd+4])
	if qClass != 1 || respQType != key.QType ||
		!strings.EqualFold(strings.TrimSuffix(respQName, "."), key.QName) {
		return
	}

	// Only cache NOERROR (0) and NXDOMAIN (3); never cache SERVFAIL/REFUSED/FORMERR.
	rcode := resp[3] & 0x0F
	if rcode != 0 && rcode != 3 {
		return
	}
	// Do not cache truncated (TC=1) responses; let the client retry over TCP.
	if (resp[2] & 0x02) != 0 {
		return
	}

	rawTTL, cacheable := computeCacheableDNSTTL(resp, rcode)
	if !cacheable || rawTTL <= 0 {
		return
	}

	if age < 0 {
		age = 0
	}
	if rawTTL <= age {
		return
	}
	effectiveTTL := rawTTL - age
	if effectiveTTL > dnsCacheMaxTTL {
		effectiveTTL = dnsCacheMaxTTL
	}
	if effectiveTTL < time.Second {
		return
	}

	cp := make([]byte, len(resp))
	copy(cp, resp)
	now := time.Now()
	ageSec := uint32(age / time.Second)

	c.mu.Lock()
	defer c.mu.Unlock()
	curGen := c.gen.Load()
	if expectedGen != 0 && expectedGen < curGen {
		return
	}
	entryGen := expectedGen
	if entryGen == 0 {
		entryGen = curGen
	}
	if existing, exists := c.entries[key]; exists && existing.gen > entryGen {
		return
	}
	if len(c.entries) >= dnsCacheMaxEntries {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= dnsCacheMaxEntries {
			removed := 0
			for k := range c.entries {
				delete(c.entries, k)
				removed++
				if removed >= 256 {
					break
				}
			}
		}
	}
	c.entries[key] = dnsCacheEntry{
		payload:    cp,
		storedAt:   now,
		expiresAt:  now.Add(effectiveTTL),
		ageSeconds: ageSec,
		gen:        entryGen,
	}
}

func (c *DNSCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.gen.Add(1)
	clear(c.entries)
	c.mu.Unlock()
}

// ClearToGeneration advances the cache generation to nextGen (or increments by 1 if nextGen == 0 or <= current)
// and evicts all entries from older generations while preserving valid entries already written for currentGen.
func (c *DNSCache) ClearToGeneration(nextGen uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	cur := c.gen.Load()
	var currentGen uint64
	if nextGen == 0 || nextGen <= cur {
		currentGen = c.gen.Add(1)
	} else {
		c.gen.Store(nextGen)
		currentGen = nextGen
	}
	for k, ent := range c.entries {
		if ent.gen < currentGen {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

func (c *DNSCache) Sweep(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	for k, v := range c.entries {
		if !now.Before(v.expiresAt) {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

// computeCacheableDNSTTL computes the RFC-compliant cache duration:
//   - Positive answer (NOERROR with ANCOUNT > 0): minimum TTL across Answer RRs (0 => do not cache).
//   - Negative answer (NXDOMAIN or NODATA with ANCOUNT == 0): min(SOA RR TTL, SOA MINIMUM) per RFC 2308 §5;
//     if no SOA record is present or TTL is 0, returns cacheable=false.
func computeCacheableDNSTTL(msg []byte, rcode byte) (time.Duration, bool) {
	if len(msg) < 12 {
		return 0, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))

	off := 12
	for i := 0; i < qd; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+4 > len(msg) {
			return 0, false
		}
		off = nextOff + 4
	}

	isNegative := rcode == 3 || (rcode == 0 && an == 0)

	var minAnswerTTL uint32
	foundAnswer := false
	for i := 0; i < an; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+10 > len(msg) {
			return 0, false
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		ttl := binary.BigEndian.Uint32(msg[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		off = nextOff + 10 + rdLen
		if off > len(msg) {
			return 0, false
		}
		if rrType == 41 { // OPT pseudo-RR
			continue
		}
		if !foundAnswer || ttl < minAnswerTTL {
			minAnswerTTL = ttl
			foundAnswer = true
		}
	}

	if !isNegative {
		if !foundAnswer || minAnswerTTL == 0 {
			return 0, false
		}
		return time.Duration(minAnswerTTL) * time.Second, true
	}

	// Negative caching (RFC 2308 §5): require a valid SOA record in Authority section.
	var negTTL uint32
	foundSOA := false
	for i := 0; i < ns; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+10 > len(msg) {
			return 0, false
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		ttl := binary.BigEndian.Uint32(msg[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		off = rdataOff + rdLen
		if off > len(msg) {
			return 0, false
		}
		if rrType == 6 { // SOA
			soaMin, ok := parseSOAMinimum(msg, rdataOff, rdLen)
			if !ok {
				return 0, false
			}
			cand := ttl
			if soaMin < cand {
				cand = soaMin
			}
			if !foundSOA || cand < negTTL {
				negTTL = cand
				foundSOA = true
			}
		}
	}
	if !foundSOA || negTTL == 0 {
		return 0, false
	}
	return time.Duration(negTTL) * time.Second, true
}

// parseSOAMinimum extracts the final 32-bit MINIMUM field from an SOA RR's RDATA:
// MNAME (domain) + RNAME (domain) + SERIAL(4) + REFRESH(4) + RETRY(4) + EXPIRE(4) + MINIMUM(4).
func parseSOAMinimum(msg []byte, rdataOff, rdLen int) (uint32, bool) {
	end := rdataOff + rdLen
	if end > len(msg) {
		return 0, false
	}
	_, next1, ok := parseDNSName(msg, rdataOff)
	if !ok || next1 >= end {
		return 0, false
	}
	_, next2, ok := parseDNSName(msg, next1)
	if !ok || next2+20 > end {
		return 0, false
	}
	return binary.BigEndian.Uint32(msg[next2+16 : next2+20]), true
}

// decrementDNSTTLs subtracts elapsedSec from every non-OPT RR's TTL in msg in place.
// Returns false if any Answer or Authority RR has expired (TTL <= elapsedSec).
func decrementDNSTTLs(msg []byte, elapsedSec uint32) bool {
	if len(msg) < 12 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+4 > len(msg) {
			return false
		}
		off = nextOff + 4
	}

	totalRR := an + ns + ar
	for i := 0; i < totalRR; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+10 > len(msg) {
			return false
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		ttl := binary.BigEndian.Uint32(msg[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		off = nextOff + 10 + rdLen
		if off > len(msg) {
			return false
		}
		if rrType == 41 { // OPT pseudo-RR uses TTL field for extended RCODE/flags; never modify
			continue
		}
		if elapsedSec >= ttl {
			if i < an+ns {
				return false
			}
			binary.BigEndian.PutUint32(msg[nextOff+4:nextOff+8], 0)
			continue
		}
		binary.BigEndian.PutUint32(msg[nextOff+4:nextOff+8], ttl-elapsedSec)
	}
	return true
}

// applyAgeToDNSResponse returns a copy of resp whose non-OPT RR TTLs are reduced by
// floor(age / time.Second), saturating at 0 so first-response wire replies honor RFC 8484 §5.1 Age.
func applyAgeToDNSResponse(resp []byte, age time.Duration) []byte {
	if age < time.Second || len(resp) < 12 {
		return resp
	}
	ageSec64 := uint64(age / time.Second)
	var ageSec uint32
	if ageSec64 > math.MaxUint32 {
		ageSec = math.MaxUint32
	} else {
		ageSec = uint32(ageSec64)
	}
	out := make([]byte, len(resp))
	copy(out, resp)
	clampDecrementDNSTTLs(out, ageSec)
	return out
}

func clampDecrementDNSTTLs(msg []byte, elapsedSec uint32) {
	if len(msg) < 12 || elapsedSec == 0 {
		return
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+4 > len(msg) {
			return
		}
		off = nextOff + 4
	}

	totalRR := an + ns + ar
	for i := 0; i < totalRR; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+10 > len(msg) {
			return
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		ttl := binary.BigEndian.Uint32(msg[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		off = nextOff + 10 + rdLen
		if off > len(msg) {
			return
		}
		if rrType == 41 { // OPT pseudo-RR uses TTL field for extended RCODE/flags; never modify
			continue
		}
		if elapsedSec >= ttl {
			binary.BigEndian.PutUint32(msg[nextOff+4:nextOff+8], 0)
		} else {
			binary.BigEndian.PutUint32(msg[nextOff+4:nextOff+8], ttl-elapsedSec)
		}
	}
}
