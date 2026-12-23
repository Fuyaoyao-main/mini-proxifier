package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	maxDNSFlightWaiters     = 64
	defaultDoHResetCooldown = 2 * time.Second
)

type dnsFlightKey struct {
	CacheGen uint64
	ProxyKey string
	QName    string
	QType    uint16
	CD       bool
	AD       bool
	DO       bool
}

func makeDNSFlightKey(cacheGen uint64, proxyKey, qname string, qtype uint16) dnsFlightKey {
	return dnsFlightKey{
		CacheGen: cacheGen,
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), ".")),
		QType:    qtype,
	}
}

func makeDNSFlightKeyForMeta(cacheGen uint64, proxyKey string, meta DNSQueryMeta) dnsFlightKey {
	return dnsFlightKey{
		CacheGen: cacheGen,
		ProxyKey: proxyKey,
		QName:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(meta.QName), ".")),
		QType:    meta.QType,
		CD:       meta.CD,
		AD:       meta.AD,
		DO:       meta.DO,
	}
}

type dnsFlightWaiter struct {
	dedupKey string
	onDone   func(resp []byte, age time.Duration, err error)
}

type dnsFlight struct {
	done        chan struct{}
	waiters     []dnsFlightWaiter
	seen        map[string]struct{}
	syncWaiters int

	resp []byte
	age  time.Duration
	err  error
}

// dnsFlightGroup deduplicates concurrent identical in-flight DNS queries across UDP:53 and TCP:53.
// Leaders perform a single upstream DoH/TCP-DNS exchange while duplicate callers attach lightweight
// callbacks (without consuming extra upstream semaphore slots or goroutines).
type dnsFlightGroup struct {
	mu      sync.Mutex
	flights map[dnsFlightKey]*dnsFlight
}

func newDNSFlightGroup() *dnsFlightGroup {
	return &dnsFlightGroup{
		flights: make(map[dnsFlightKey]*dnsFlight, 64),
	}
}

// Attach joins an existing in-flight lookup for key if one is active.
// If dedupKey is non-empty and already registered on this flight (e.g. identical UDP retransmit
// from the same client socket and TxID), it is treated as attached without adding a duplicate waiter.
func (g *dnsFlightGroup) Attach(
	key dnsFlightKey,
	maxWaiters int,
	dedupKey string,
	onDone func(resp []byte, age time.Duration, err error),
) (attached bool, full bool) {
	if g == nil {
		return false, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	f, ok := g.flights[key]
	if !ok {
		return false, false
	}
	return g.attachLocked(f, maxWaiters, dedupKey, onDone)
}

// StartOrAttach either starts a new in-flight lookup (returning isLeader=true) or attaches to an
// already-active lookup for the same key (returning isLeader=false).
func (g *dnsFlightGroup) StartOrAttach(
	key dnsFlightKey,
	maxWaiters int,
	dedupKey string,
	onDone func(resp []byte, age time.Duration, err error),
) (f *dnsFlight, isLeader bool, full bool) {
	if g == nil {
		return nil, true, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if existing, ok := g.flights[key]; ok {
		_, isFull := g.attachLocked(existing, maxWaiters, dedupKey, onDone)
		return existing, false, isFull
	}
	f = &dnsFlight{
		done: make(chan struct{}),
	}
	if dedupKey != "" {
		f.seen = map[string]struct{}{dedupKey: {}}
	}
	g.flights[key] = f
	return f, true, false
}

func (g *dnsFlightGroup) attachLocked(
	f *dnsFlight,
	maxWaiters int,
	dedupKey string,
	onDone func(resp []byte, age time.Duration, err error),
) (attached bool, full bool) {
	if dedupKey != "" {
		if f.seen == nil {
			f.seen = make(map[string]struct{}, 4)
		}
		if _, dup := f.seen[dedupKey]; dup {
			return true, false
		}
	}
	if maxWaiters > 0 && len(f.waiters) >= maxWaiters {
		return false, true
	}
	if dedupKey != "" {
		f.seen[dedupKey] = struct{}{}
	}
	if onDone != nil {
		f.waiters = append(f.waiters, dnsFlightWaiter{
			dedupKey: dedupKey,
			onDone:   onDone,
		})
	}
	return true, false
}

// Finish completes an in-flight lookup, removes it from the active table, wakes synchronous
// Do() waiters, and delivers results to all attached asynchronous callbacks.
// Returns the number of attached asynchronous waiters that were notified.
func (g *dnsFlightGroup) Finish(key dnsFlightKey, f *dnsFlight, resp []byte, age time.Duration, err error) int {
	if g == nil || f == nil {
		return 0
	}
	var respCopy []byte
	if len(resp) > 0 {
		respCopy = make([]byte, len(resp))
		copy(respCopy, resp)
	}

	g.mu.Lock()
	if cur, ok := g.flights[key]; ok && cur == f {
		delete(g.flights, key)
	}
	f.resp = respCopy
	f.age = age
	f.err = err
	waiters := f.waiters
	f.waiters = nil
	f.seen = nil
	close(f.done)
	g.mu.Unlock()

	for _, w := range waiters {
		if w.onDone != nil {
			w.onDone(respCopy, age, err)
		}
	}
	return len(waiters)
}

// Do executes fn at most once for concurrent callers sharing key, returning a cloned response
// with txID rewritten for the calling query.
func (g *dnsFlightGroup) Do(
	ctx context.Context,
	key dnsFlightKey,
	txID uint16,
	fn func() ([]byte, time.Duration, error),
) (resp []byte, age time.Duration, shared bool, err error) {
	if g == nil {
		r, a, e := fn()
		return cloneWithTxID(r, txID), a, false, e
	}

	g.mu.Lock()
	if existing, ok := g.flights[key]; ok {
		existing.syncWaiters++
		g.mu.Unlock()
		select {
		case <-existing.done:
			if existing.err != nil {
				return nil, 0, true, existing.err
			}
			return cloneWithTxID(existing.resp, txID), existing.age, true, nil
		case <-ctx.Done():
			return nil, 0, true, ctx.Err()
		}
	}
	f := &dnsFlight{
		done: make(chan struct{}),
	}
	g.flights[key] = f
	g.mu.Unlock()

	var (
		rawResp []byte
		rawAge  time.Duration
		rawErr  error
	)
	defer func() {
		// Ensure the flight is always cleaned up even if fn panics.
		g.Finish(key, f, rawResp, rawAge, rawErr)
	}()

	rawResp, rawAge, rawErr = fn()
	if rawErr != nil {
		return nil, 0, false, rawErr
	}
	return cloneWithTxID(rawResp, txID), rawAge, false, nil
}

// InFlightCount returns the current number of active singleflight keys (for diagnostics/tests).
func (g *dnsFlightGroup) InFlightCount() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.flights)
}

func cloneWithTxID(resp []byte, txID uint16) []byte {
	if len(resp) == 0 {
		return nil
	}
	out := make([]byte, len(resp))
	copy(out, resp)
	if len(out) >= 2 {
		binary.BigEndian.PutUint16(out[0:2], txID)
	}
	return out
}

// isRetryableStaleConnErr reports whether err indicates a fast stale/half-open pooled connection
// failure (e.g. after S3 sleep resume or upstream proxy restart) safe to retry once on a fresh
// HTTP/2 transport because RFC 8484 DNS queries are idempotent.
func isRetryableStaleConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unexpected eof") ||
		strings.Contains(lower, ": eof") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "forcibly closed") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "client connection lost") ||
		strings.Contains(lower, "server sent goaway")
}

// isTransportResettableErr reports whether a DoH error indicates transport/connection trouble
// (stale pooled HTTP/2 socket, timeout, proxy drop) warranting a rate-limited pool reset.
func isTransportResettableErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if isRetryableStaleConnErr(err) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "http2:") ||
		strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "tls handshake") ||
		strings.Contains(lower, "dial proxy") ||
		strings.Contains(lower, "connectex")
}
