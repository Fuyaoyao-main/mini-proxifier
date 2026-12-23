package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mini-proxifier/internal/config"
)

func TestDNSFlightGroupCoalescesConcurrentDoAndRewritesTxID(t *testing.T) {
	fg := newDNSFlightGroup()
	key := makeDNSFlightKey(1, "nano", "Play.GoogleAPIs.com.", 1)

	var upstreamCalls atomic.Int32
	leaderStarted := make(chan struct{}, 1)
	gate := make(chan struct{})

	const callers = 16
	var wg sync.WaitGroup
	errs := make(chan error, callers)

	for i := 0; i < callers; i++ {
		wg.Add(1)
		txID := uint16(0x1000 + i)
		go func(id uint16) {
			defer wg.Done()
			resp, age, _, err := fg.Do(context.Background(), key, id, func() ([]byte, time.Duration, error) {
				upstreamCalls.Add(1)
				select {
				case leaderStarted <- struct{}{}:
				default:
				}
				<-gate
				ans := buildTestDNSQuery(0x0001, "play.googleapis.com", 1)
				ans[2] |= 0x80
				return ans, 5 * time.Second, nil
			})
			if err != nil {
				errs <- fmt.Errorf("tx 0x%04x err: %w", id, err)
				return
			}
			if age != 5*time.Second {
				errs <- fmt.Errorf("tx 0x%04x age=%v want 5s", id, age)
				return
			}
			if gotID := binary.BigEndian.Uint16(resp[0:2]); gotID != id {
				errs <- fmt.Errorf("txID mismatch: got 0x%04x want 0x%04x", gotID, id)
				return
			}
		}(txID)
	}

	// Wait deterministically for the leader and all remaining followers to attach before releasing upstream.
	select {
	case <-leaderStarted:
	case <-time.After(2 * time.Second):
		close(gate)
		t.Fatal("timed out waiting for singleflight leader to start")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fg.mu.Lock()
		f := fg.flights[key]
		joined := 0
		if f != nil {
			joined = f.syncWaiters
		}
		fg.mu.Unlock()
		if joined >= callers-1 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream call for %d concurrent queries, got %d", callers, got)
	}
	if fg.InFlightCount() != 0 {
		t.Fatalf("expected 0 remaining in-flight keys, got %d", fg.InFlightCount())
	}
}

func TestDNSFlightGroupUDPAttachDedupAndGenerationIsolation(t *testing.T) {
	fg := newDNSFlightGroup()
	kGen1 := makeDNSFlightKey(1, "nano", "example.com", 1)
	kGen2 := makeDNSFlightKey(2, "nano", "example.com", 1)

	f1, leader1, full1 := fg.StartOrAttach(kGen1, 4, "sock1#100", nil)
	if !leader1 || full1 || f1 == nil {
		t.Fatalf("expected first caller to become leader, got leader=%v full=%v", leader1, full1)
	}

	// Identical retransmit (same dedupKey) attaches without occupying an extra waiter slot.
	var retransmitCalled atomic.Int32
	if attached, full := fg.Attach(kGen1, 4, "sock1#100", func([]byte, time.Duration, error) {
		retransmitCalled.Add(1)
	}); !attached || full {
		t.Fatalf("expected duplicate retransmit to attach cleanly: attached=%v full=%v", attached, full)
	}

	// Distinct waiter attaches and receives notification on Finish.
	var waiterCalled atomic.Int32
	if attached, full := fg.Attach(kGen1, 4, "sock2#200", func(resp []byte, age time.Duration, err error) {
		if err == nil && len(resp) >= 12 && age == 3*time.Second {
			waiterCalled.Add(1)
		}
	}); !attached || full {
		t.Fatalf("expected distinct waiter to attach: attached=%v full=%v", attached, full)
	}

	// Different cache generation must NOT join gen1 flight.
	f2, leader2, _ := fg.StartOrAttach(kGen2, 4, "sock3#300", nil)
	if !leader2 || f2 == f1 {
		t.Fatalf("expected gen2 query to start separate flight from gen1")
	}

	ans := buildTestDNSQuery(0x0001, "example.com", 1)
	ans[2] |= 0x80
	notified := fg.Finish(kGen1, f1, ans, 3*time.Second, nil)
	if notified != 1 || waiterCalled.Load() != 1 || retransmitCalled.Load() != 0 {
		t.Fatalf("unexpected waiter delivery: notified=%d waiter=%d retransmit=%d",
			notified, waiterCalled.Load(), retransmitCalled.Load())
	}

	fg.Finish(kGen2, f2, ans, 0, nil)
	if fg.InFlightCount() != 0 {
		t.Fatalf("expected 0 in-flight entries after Finish, got %d", fg.InFlightCount())
	}
}

func TestDoHClientPoolResetOnErrorAndCooldown(t *testing.T) {
	pool := NewDoHClientPool()
	pool.resetCooldown = 100 * time.Millisecond
	var created atomic.Int32
	pool.newClientFn = func(config.ProxyConfig) *http.Client {
		created.Add(1)
		return &http.Client{Transport: &http.Transport{}}
	}

	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:65532"}
	c1 := pool.ClientFor(proxy)

	// Non-transport HTTP error must NOT reset the client pool.
	if pool.ResetOnError(proxy, c1, errors.New("doh http status 400 Bad Request")) {
		t.Fatal("non-transport HTTP error unexpectedly reset DoH client pool")
	}

	// Transport EOF resets c1 -> next ClientFor returns fresh c2.
	if !pool.ResetOnError(proxy, c1, fmt.Errorf("doh request: %w", io.EOF)) {
		t.Fatal("expected EOF transport error to reset DoH client pool")
	}
	c2 := pool.ClientFor(proxy)
	if c2 == c1 {
		t.Fatal("expected new http.Client after ResetOnError")
	}

	// Late failure arriving for old c1 must NOT evict fresh c2.
	if pool.ResetOnError(proxy, c1, fmt.Errorf("doh request: %w", io.ErrUnexpectedEOF)) {
		t.Fatal("stale c1 error unexpectedly evicted fresh c2")
	}
	if pool.ClientFor(proxy) != c2 {
		t.Fatal("expected c2 to remain active")
	}

	// Immediate failure on c2 inside cooldown window must not thrash.
	if pool.ResetOnError(proxy, c2, context.DeadlineExceeded) {
		t.Fatal("expected reset cooldown to suppress immediate back-to-back reset")
	}

	// After cooldown elapses, c2 can be reset on timeout.
	time.Sleep(120 * time.Millisecond)
	if !pool.ResetOnError(proxy, c2, context.DeadlineExceeded) {
		t.Fatal("expected ResetOnError to succeed after cooldown")
	}
	c3 := pool.ClientFor(proxy)
	if c3 == c2 || created.Load() != 3 {
		t.Fatalf("expected 3rd client after post-cooldown reset, created=%d", created.Load())
	}
}

func TestQueryDoHWithRecoveryRetriesOnceOnStaleEOF(t *testing.T) {
	eng := New(config.DefaultConfig())
	var clientSeq atomic.Int32
	var attempts atomic.Int32

	eng.dohPool.newClientFn = func(config.ProxyConfig) *http.Client {
		seq := clientSeq.Add(1)
		return &http.Client{
			Transport: reviewCustomTransport{fn: func(req *http.Request) (*http.Response, error) {
				attempts.Add(1)
				if seq == 1 {
					return nil, io.ErrUnexpectedEOF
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

	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:65532"}
	q := buildTestDNSQuery(0x4242, "example.test", 1)
	resp, _, err := eng.queryDoHWithRecovery(context.Background(), proxy, "https://resolver.test/dns-query", q, 3*time.Second)
	if err != nil {
		t.Fatalf("expected transparent retry after stale EOF, got error: %v", err)
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x4242 || (resp[2]&0x80) == 0 {
		t.Fatalf("unexpected DNS reply after retry: %x", resp)
	}
	if attempts.Load() != 2 || clientSeq.Load() != 2 {
		t.Fatalf("expected 2 attempts across 2 clients, got attempts=%d clients=%d", attempts.Load(), clientSeq.Load())
	}
}

func TestQueryDoHWithRecoveryDoesNotRetryOnDeadlineExceeded(t *testing.T) {
	eng := New(config.DefaultConfig())
	var attempts atomic.Int32
	eng.dohPool.newClientFn = func(config.ProxyConfig) *http.Client {
		return &http.Client{
			Transport: reviewCustomTransport{fn: func(*http.Request) (*http.Response, error) {
				attempts.Add(1)
				return nil, context.DeadlineExceeded
			}},
		}
	}

	proxy := config.ProxyConfig{Type: "socks5", Address: "127.0.0.1:65532"}
	q := buildTestDNSQuery(0x5151, "timeout.test", 1)
	if _, _, err := eng.queryDoHWithRecovery(context.Background(), proxy, "https://resolver.test/dns-query", q, 2*time.Second); err == nil {
		t.Fatal("expected timeout error")
	}
	if attempts.Load() != 1 {
		t.Fatalf("deadline exceeded should reset pool for next query without synchronous retry, got attempts=%d", attempts.Load())
	}
}
