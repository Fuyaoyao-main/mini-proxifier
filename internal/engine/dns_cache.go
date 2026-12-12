package engine

import (
	"encoding/binary"
	"strings"
	"sync"
	"time"
)

const (
	dnsCacheMaxEntries = 2048
	dnsCacheMinTTL     = 5 * time.Second
	dnsCacheMaxTTL     = 60 * time.Second
	dnsCacheNXTTL      = 15 * time.Second
)

type dnsCacheKey struct {
	ProxyKey string
	QName    string
	QType    uint16
}

type dnsCacheEntry struct {
	payload   []byte
	expiresAt time.Time
}

// DNSCache is a bounded, concurrency-safe in-memory cache for proxied DNS responses.
// It eliminates repeated upstream TCP round-trips when system Dnscache (svchost.exe) is intercepted.
type DNSCache struct {
	mu      sync.RWMutex
	entries map[dnsCacheKey]dnsCacheEntry
}

func NewDNSCache() *DNSCache {
	return &DNSCache{
		entries: make(map[dnsCacheKey]dnsCacheEntry, 256),
	}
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
	now := time.Now()
	c.mu.RLock()
	ent, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || now.After(ent.expiresAt) || len(ent.payload) < 12 {
		return nil, false
	}
	out := make([]byte, len(ent.payload))
	copy(out, ent.payload)
	binary.BigEndian.PutUint16(out[0:2], txID)
	return out, true
}

func (c *DNSCache) Put(proxyKey, qname string, qtype uint16, resp []byte) {
	if c == nil || qname == "" || len(resp) < 12 {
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

	ttl := extractMinDNSTTL(resp)
	if rcode == 3 {
		if ttl == 0 || ttl > dnsCacheNXTTL {
			ttl = dnsCacheNXTTL
		}
	}
	if ttl < dnsCacheMinTTL {
		ttl = dnsCacheMinTTL
	}
	if ttl > dnsCacheMaxTTL {
		ttl = dnsCacheMaxTTL
	}

	cp := make([]byte, len(resp))
	copy(cp, resp)
	key := dnsCacheKey{
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(qname, ".")),
		QType:    qtype,
	}
	now := time.Now()

	c.mu.Lock()
	if len(c.entries) >= dnsCacheMaxEntries {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= dnsCacheMaxEntries {
			// Evict arbitrary excess entries to keep bounded memory.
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
		payload:   cp,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()
}

func (c *DNSCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func (c *DNSCache) Sweep(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	for k, v := range c.entries {
		if now.After(v.expiresAt) {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

// extractMinDNSTTL parses Answer and Authority RR TTLs from a DNS response packet.
func extractMinDNSTTL(msg []byte) time.Duration {
	if len(msg) < 12 {
		return 0
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))

	off := 12
	for i := 0; i < qd; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+4 > len(msg) {
			return 0
		}
		off = nextOff + 4
	}

	var minTTL uint32
	found := false
	rrCount := an + ns
	for i := 0; i < rrCount; i++ {
		_, nextOff, ok := parseDNSName(msg, off)
		if !ok || nextOff+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		ttl := binary.BigEndian.Uint32(msg[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		off = nextOff + 10 + rdLen
		if off > len(msg) {
			break
		}
		if rrType == 41 { // OPT pseudo-RR
			continue
		}
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	if !found {
		return 0
	}
	return time.Duration(minTTL) * time.Second
}
