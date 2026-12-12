package proc

import (
	"net"
	"os"
	"strings"
	"testing"
)

func TestResolverAndTCPTableSelf(t *testing.T) {
	pid := uint32(os.Getpid())
	r := NewResolver()
	info := r.Lookup(pid)
	if info.PID != pid || info.Name == "" || !strings.HasSuffix(strings.ToLower(info.Name), ".exe") {
		t.Fatalf("unexpected self process info: %+v", info)
	}

	// Open a real local TCP listener and verify LookupTCPOwnerPID finds our PID!
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	addrPort := ln.Addr().(*net.TCPAddr).AddrPort()
	gotPID, ok := LookupTCPOwnerPID(false, addrPort.Addr(), addrPort.Port())
	if !ok || gotPID != pid {
		t.Fatalf("LookupTCPOwnerPID(%s) = (%d, %v), want (%d, true)", addrPort, gotPID, ok, pid)
	}

	pids := LookupTCPListenerPIDs(addrPort.Port())
	foundSelf := false
	for _, p := range pids {
		if p == pid {
			foundSelf = true
			break
		}
	}
	if !foundSelf {
		t.Fatalf("LookupTCPListenerPIDs(%d) = %v, want it to include self PID %d", addrPort.Port(), pids, pid)
	}
}
