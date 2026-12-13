package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"mini-proxifier/internal/config"
)

func TestCloseAllActiveConnsUnblocksRelay(t *testing.T) {
	eng := New(config.DefaultConfig())

	c1, peer1 := net.Pipe()
	c2, peer2 := net.Pipe()
	defer peer1.Close()
	defer peer2.Close()

	if !eng.trackConn(c1) || !eng.trackConn(c2) {
		t.Fatal("failed to track live connections")
	}

	done := make(chan error, 1)
	go func() {
		done <- eng.relayBidirectional(context.Background(), c1, c2, 0)
	}()

	// Let relay goroutines enter blocking Read().
	time.Sleep(30 * time.Millisecond)

	closedCount := eng.closeAllActiveConns()
	if closedCount != 2 {
		t.Fatalf("expected 2 closed sockets, got %d", closedCount)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected non-nil error when active sockets were forcibly closed")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("relayBidirectional remained blocked after closeAllActiveConns")
	}

	// After stopping=true, newly arriving connections must be rejected and closed immediately.
	c3, peer3 := net.Pipe()
	defer peer3.Close()
	if eng.trackConn(c3) {
		t.Fatal("expected trackConn to reject new connection after stopping")
	}
}

func TestRelayHalfCloseAndIdleTimeoutsPreventZombies(t *testing.T) {
	eng := New(config.DefaultConfig())

	// Case 1: One side sends EOF (half-close), other side stays silent -> must exit cleanly after halfCloseTimeout.
	c1, peer1 := net.Pipe()
	c2, peer2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer peer2.Close()

	done := make(chan error, 1)
	go func() {
		done <- eng.relayBidirectionalWithTimeouts(context.Background(), c1, c2, 0, 80*time.Millisecond, 5*time.Second)
	}()

	time.Sleep(20 * time.Millisecond)
	_ = peer1.Close() // triggers clean EOF on c1 -> c2 direction

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean half-close exit to return nil, got %v", err)
		}
	case <-time.After(600 * time.Millisecond):
		t.Fatal("relayBidirectional leaked after half-close")
	}

	// Case 2: Both sides completely silent -> must exit with timeout error after idleTimeout.
	c3, peer3 := net.Pipe()
	c4, peer4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	defer peer3.Close()
	defer peer4.Close()

	doneIdle := make(chan error, 1)
	go func() {
		doneIdle <- eng.relayBidirectionalWithTimeouts(context.Background(), c3, c4, 0, 50*time.Millisecond, 100*time.Millisecond)
	}()

	select {
	case err := <-doneIdle:
		if !errors.Is(err, errRelayTimeout) {
			t.Fatalf("expected errRelayTimeout on idle connection, got %v", err)
		}
	case <-time.After(600 * time.Millisecond):
		t.Fatal("relayBidirectional leaked on completely idle connection")
	}
}

func TestNATTableNeverSweepsActiveEntries(t *testing.T) {
	nat := NewNATTable()
	key := NATKey{ClientIP: netip.MustParseAddr("192.168.1.10"), ClientPort: 54321}
	origIP := netip.MustParseAddr("142.251.12.157")
	gen := nat.Put(key, NATEntry{
		OrigDstIP:   origIP,
		OrigDstPort: 443,
	})
	snap, ok := nat.Claim(key, origIP)
	if !ok || snap.Gen != gen {
		t.Fatalf("Claim failed: ok=%v snap=%+v", ok, snap)
	}

	// Even 1 hour later (and even if a FIN called MarkClosed), active entry must NOT be evicted!
	nat.MarkClosed(key, gen)
	future := time.Now().Add(time.Hour)
	if removed := nat.Sweep(future, 30*time.Second, 60*time.Second); removed != 0 {
		t.Fatalf("expected active NAT entry to be protected from sweep, got removed=%d", removed)
	}
	if _, ok := nat.GetSnapshot(key); !ok {
		t.Fatal("active NAT entry vanished after Sweep")
	}

	// Once handleRedirectedConn exits and marks inactive+closed with matching gen, Sweep evicts it after closedGrace.
	if !nat.MarkInactiveClosed(key, gen) {
		t.Fatal("MarkInactiveClosed with matching gen returned false")
	}
	if removed := nat.Sweep(time.Now().Add(time.Minute), 30*time.Second, 60*time.Second); removed != 1 {
		t.Fatalf("expected inactive closed NAT entry to be swept, got removed=%d", removed)
	}
}
