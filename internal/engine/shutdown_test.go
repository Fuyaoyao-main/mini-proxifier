package engine

import (
	"net"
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

	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.relayBidirectional(c1, c2, 0)
	}()

	// Let relay goroutines enter blocking Read().
	time.Sleep(30 * time.Millisecond)

	closedCount := eng.closeAllActiveConns()
	if closedCount != 2 {
		t.Fatalf("expected 2 closed sockets, got %d", closedCount)
	}

	select {
	case <-done:
		// Relay unblocked cleanly!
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
