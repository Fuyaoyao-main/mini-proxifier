package engine

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	dohFailoverLogCooldown = 15 * time.Second
	dohCooldownStep1       = 15 * time.Second
	dohCooldownStep2       = 30 * time.Second
	dohCooldownMax         = 60 * time.Second

	// DoHFailoverOff disables DoH failover completely; only the configured primary endpoint is queried.
	DoHFailoverOff = "off"
	// DoHFailoverSameProvider (default) restricts failover to backup endpoints operated by the same
	// public DoH provider (e.g. cloudflare-dns.com -> 1.1.1.1 / 1.0.0.1) without crossing providers.
	DoHFailoverSameProvider = "same_provider"
	// DoHFailoverPublic permits failover across well-known public DoH providers when explicitly opted in.
	DoHFailoverPublic = "public"
)

// NormalizeDoHFailoverPolicy normalizes a raw DoH failover policy string into one of
// DoHFailoverOff, DoHFailoverSameProvider (default), or DoHFailoverPublic.
func NormalizeDoHFailoverPolicy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DoHFailoverOff:
		return DoHFailoverOff
	case DoHFailoverPublic:
		return DoHFailoverPublic
	case DoHFailoverSameProvider, "":
		return DoHFailoverSameProvider
	default:
		return DoHFailoverSameProvider
	}
}

// DoHQueryOutcome captures structured per-probe/query failover telemetry so startup and
// diagnostic logs accurately distinguish healthy primary endpoints from degraded fallbacks.
type DoHQueryOutcome struct {
	PrimaryHost       string
	PrimaryOK         bool
	PrimaryInCooldown bool
	PrimaryErr        string
	ActualHost        string
	ActualURL         string
	FailoverCount     int
	UsedFallback      bool
	TotalDuration     time.Duration
}

// FormatDoHProbeReport formats a truthful diagnostic line describing an upstream DoH probe outcome.
func FormatDoHProbeReport(proxyName, proxyAddr string, outcome DoHQueryOutcome, err error) string {
	primary := strings.TrimSpace(outcome.PrimaryHost)
	if primary == "" {
		primary = "unknown"
	}
	actual := strings.TrimSpace(outcome.ActualHost)
	if actual == "" && strings.TrimSpace(outcome.ActualURL) != "" {
		actual = dohHostOf(outcome.ActualURL)
	}
	if actual == "" {
		actual = primary
	}
	totalMs := outcome.TotalDuration.Milliseconds()

	if err != nil {
		return fmt.Sprintf(
			"[WARN]  Upstream DoH probe via %q (%s) FAILED: primary=%s (available=false), failovers=%d, total=%dms, err=%v",
			proxyName, proxyAddr, primary, outcome.FailoverCount, totalMs, err,
		)
	}
	if outcome.PrimaryOK && !outcome.UsedFallback {
		return fmt.Sprintf(
			"[READY] Upstream DoH probe via %q (%s) OK: primary=%s (available=true), endpoint=%s, failovers=0, total=%dms",
			proxyName, proxyAddr, primary, actual, totalMs,
		)
	}
	reason := strings.TrimSpace(outcome.PrimaryErr)
	if reason == "" {
		if outcome.PrimaryInCooldown {
			reason = "in_cooldown"
		} else {
			reason = "unavailable"
		}
	}
	return fmt.Sprintf(
		"[WARN]  Upstream DoH probe via %q (%s) DEGRADED: primary=%s (available=false, reason=%s), actual_endpoint=%s, failovers=%d, total=%dms",
		proxyName, proxyAddr, primary, reason, actual, outcome.FailoverCount, totalMs,
	)
}

// builtinPublicDoHFallbacks are well-known public RFC 8484 DoH resolvers used strictly
// as failover candidates over the exact same upstream proxy (zero DNS leak).
// 1.1.1.1 precedes dns.google because IP literals avoid remote DNS lookup inside the proxy.
var builtinPublicDoHFallbacks = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://1.1.1.1/dns-query",
	"https://dns.google/dns-query",
}

var dohProviderOfHost = map[string]string{
	"cloudflare-dns.com": "cloudflare",
	"1.1.1.1":            "cloudflare",
	"1.0.0.1":            "cloudflare",
	"dns.google":         "google",
	"8.8.8.8":            "google",
	"8.8.4.4":            "google",
	"dns.quad9.net":      "quad9",
}

var sameProviderDoHFallbacks = map[string][]string{
	"cloudflare": {
		"https://1.1.1.1/dns-query",
		"https://1.0.0.1/dns-query",
		"https://cloudflare-dns.com/dns-query",
	},
	"google": {
		"https://8.8.8.8/dns-query",
		"https://8.8.4.4/dns-query",
		"https://dns.google/dns-query",
	},
	"quad9": {
		"https://dns.quad9.net/dns-query",
	},
}

func dohHostOf(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(trimmed)
}

// buildDoHCandidates returns the ordered DoH endpoints for primaryURL under the default
// same_provider failover policy.
func buildDoHCandidates(primaryURL string) []string {
	return buildDoHCandidatesWithPolicy(primaryURL, DoHFailoverSameProvider)
}

// buildDoHCandidatesWithPolicy returns the ordered DoH endpoints for primaryURL honoring policy:
//   - off: only [primary]
//   - same_provider (default): [primary] plus backup endpoints from the same public provider only
//   - public: [primary] plus same-provider backups and other well-known public DoH resolvers
//
// Private/corporate custom DoH URLs are never paired with third-party public fallbacks under any policy.
func buildDoHCandidatesWithPolicy(primaryURL, policy string) []string {
	primary := strings.TrimSpace(primaryURL)
	if primary == "" {
		return nil
	}
	normPolicy := NormalizeDoHFailoverPolicy(policy)
	if normPolicy == DoHFailoverOff {
		return []string{primary}
	}

	primaryHost := dohHostOf(primary)
	provider, isPublic := dohProviderOfHost[primaryHost]
	if !isPublic {
		return []string{primary}
	}

	out := make([]string, 0, len(sameProviderDoHFallbacks[provider])+len(builtinPublicDoHFallbacks)+1)
	seenHosts := map[string]struct{}{primaryHost: {}}
	out = append(out, primary)

	for _, cand := range sameProviderDoHFallbacks[provider] {
		h := dohHostOf(cand)
		if _, dup := seenHosts[h]; dup {
			continue
		}
		seenHosts[h] = struct{}{}
		out = append(out, cand)
	}

	if normPolicy == DoHFailoverPublic {
		for _, cand := range builtinPublicDoHFallbacks {
			h := dohHostOf(cand)
			if _, dup := seenHosts[h]; dup {
				continue
			}
			seenHosts[h] = struct{}{}
			out = append(out, cand)
		}
	}
	return out
}

// isDoHFailoverEligibleErr reports whether an error from a DoH endpoint warrants failing over
// to a backup public DoH endpoint through the same upstream proxy.
func isDoHFailoverEligibleErr(err error) bool {
	if err == nil {
		return false
	}
	if isTransportResettableErr(err) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "doh http status 5") ||
		strings.Contains(lower, "doh http status 429")
}

type dohEndpointKey struct {
	ProxyKey string
	Host     string
}

type dohEndpointState struct {
	failures      int
	cooldownUntil time.Time
	lastWarnAt    time.Time
}

// dohEndpointHealth tracks transient DoH endpoint failures per (proxy, host) so degraded
// resolvers enter short cooldowns instead of stalling every browser DNS lookup behind a timeout.
type dohEndpointHealth struct {
	mu     sync.Mutex
	states map[dohEndpointKey]*dohEndpointState
}

func newDoHEndpointHealth() *dohEndpointHealth {
	return &dohEndpointHealth{
		states: make(map[dohEndpointKey]*dohEndpointState, 8),
	}
}

func (h *dohEndpointHealth) Clear() {
	if h == nil {
		return
	}
	h.mu.Lock()
	clear(h.states)
	h.mu.Unlock()
}

func (h *dohEndpointHealth) OrderCandidates(proxyKey string, candidates []string, now time.Time) []string {
	if h == nil || len(candidates) <= 1 {
		return candidates
	}
	type coolingItem struct {
		url   string
		until time.Time
		idx   int
	}
	healthy := make([]string, 0, len(candidates))
	var cooling []coolingItem

	h.mu.Lock()
	for i, cand := range candidates {
		st, ok := h.states[dohEndpointKey{ProxyKey: proxyKey, Host: dohHostOf(cand)}]
		if !ok || !now.Before(st.cooldownUntil) {
			healthy = append(healthy, cand)
			continue
		}
		cooling = append(cooling, coolingItem{url: cand, until: st.cooldownUntil, idx: i})
	}
	h.mu.Unlock()

	if len(cooling) == 0 {
		return healthy
	}
	sort.Slice(cooling, func(i, j int) bool {
		if cooling[i].until.Equal(cooling[j].until) {
			return cooling[i].idx < cooling[j].idx
		}
		return cooling[i].until.Before(cooling[j].until)
	})
	for _, item := range cooling {
		healthy = append(healthy, item.url)
	}
	return healthy
}

func (h *dohEndpointHealth) RecordSuccess(proxyKey, dohURL string) {
	if h == nil {
		return
	}
	key := dohEndpointKey{ProxyKey: proxyKey, Host: dohHostOf(dohURL)}
	h.mu.Lock()
	if st, ok := h.states[key]; ok {
		st.failures = 0
		st.cooldownUntil = time.Time{}
	}
	h.mu.Unlock()
}

func (h *dohEndpointHealth) RecordFailure(proxyKey, dohURL string, now time.Time, err error) {
	if h == nil || !isDoHFailoverEligibleErr(err) {
		return
	}
	key := dohEndpointKey{ProxyKey: proxyKey, Host: dohHostOf(dohURL)}
	h.mu.Lock()
	st, ok := h.states[key]
	if !ok {
		st = &dohEndpointState{}
		h.states[key] = st
	}
	st.failures++
	var cd time.Duration
	switch st.failures {
	case 1:
		cd = dohCooldownStep1
	case 2:
		cd = dohCooldownStep2
	default:
		cd = dohCooldownMax
	}
	st.cooldownUntil = now.Add(cd)
	h.mu.Unlock()
}

func (h *dohEndpointHealth) ShouldLogFailover(proxyKey, dohURL string, now time.Time) bool {
	if h == nil {
		return true
	}
	key := dohEndpointKey{ProxyKey: proxyKey, Host: dohHostOf(dohURL)}
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.states[key]
	if !ok {
		st = &dohEndpointState{}
		h.states[key] = st
	}
	if !st.lastWarnAt.IsZero() && now.Sub(st.lastWarnAt) < dohFailoverLogCooldown {
		return false
	}
	st.lastWarnAt = now
	return true
}

func computeDoHAttemptTimeout(remaining time.Duration, idx, total int) time.Duration {
	if remaining <= 0 {
		return 0
	}
	if idx >= total-1 || total <= 1 {
		return remaining
	}
	if idx == 0 {
		t := remaining * 55 / 100
		if t < 1500*time.Millisecond {
			t = min(remaining, 1500*time.Millisecond)
		}
		if t > 3200*time.Millisecond {
			t = 3200 * time.Millisecond
		}
		return t
	}
	t := remaining * 55 / 100
	if t < 1200*time.Millisecond {
		t = min(remaining, 1200*time.Millisecond)
	}
	if t > 2000*time.Millisecond {
		t = 2000 * time.Millisecond
	}
	return t
}

func buildDoHProbeQuery() []byte {
	// Standard RFC 1035 query for example.com IN A (TxID=0x4D50 "MP").
	return []byte{
		0x4D, 0x50, 0x01, 0x00,
		0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,
		0x00, 0x01, 0x00, 0x01,
	}
}
