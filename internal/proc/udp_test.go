package proc

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestLookupUDPOwnerPIDSelf(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer conn.Close()

	laddr := conn.LocalAddr().(*net.UDPAddr)
	ip := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	pid, ok := LookupUDPOwnerPID(false, ip, uint16(laddr.Port))
	if !ok {
		t.Fatalf("LookupUDPOwnerPID did not find self UDP socket on port %d", laddr.Port)
	}
	if pid != uint32(os.Getpid()) {
		t.Fatalf("expected PID %d, got %d", os.Getpid(), pid)
	}
}
