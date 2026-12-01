package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, flags uint8) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 6 // TCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50 // Data offset = 5 (20 bytes)
	pkt[33] = flags
	return pkt
}

func TestIPv4ReflectionRoundTrip(t *testing.T) {
	clientIP := [4]byte{192, 168, 1, 10}
	remoteIP := [4]byte{142, 250, 190, 10}
	pkt := buildIPv4TCP(clientIP, remoteIP, 54321, 443, TCPFlagSYN)

	info, ok := ParseTCPPacket(pkt)
	if !ok || info.IsIPv6 || info.SrcPort != 54321 || info.DstPort != 443 || info.TCPFlags != TCPFlagSYN {
		t.Fatalf("unexpected ParseTCPPacket: %+v ok=%v", info, ok)
	}

	// Forward reflection: 192.168.1.10:54321 -> 142.250.190.10:443
	// becomes 142.250.190.10:54321 -> 192.168.1.10:38990
	ReflectForward(pkt, info, 38990)
	fwd, ok := ParseTCPPacket(pkt)
	if !ok {
		t.Fatal("failed to parse reflected forward packet")
	}
	if fwd.SrcIP.String() != "142.250.190.10" || fwd.DstIP.String() != "192.168.1.10" ||
		fwd.SrcPort != 54321 || fwd.DstPort != 38990 {
		t.Fatalf("forward reflection mismatch: %+v", fwd)
	}

	// Simulate proxy reply: 192.168.1.10:38990 -> 142.250.190.10:54321
	reply := buildIPv4TCP(clientIP, remoteIP, 38990, 54321, TCPFlagSYN|TCPFlagACK)
	rinfo, ok := ParseTCPPacket(reply)
	if !ok {
		t.Fatal("failed to parse reply")
	}
	ReflectReverse(reply, rinfo, 443)
	rev, ok := ParseTCPPacket(reply)
	if !ok {
		t.Fatal("failed to parse reflected reverse packet")
	}
	if rev.SrcIP.String() != "142.250.190.10" || rev.DstIP.String() != "192.168.1.10" ||
		rev.SrcPort != 443 || rev.DstPort != 54321 {
		t.Fatalf("reverse reflection mismatch: %+v", rev)
	}
}

func TestIsPrivateOrSpecial(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"192.168.1.1", true},
		{"10.0.0.5", true},
		{"172.16.0.1", true},
		{"::1", true},
		{"fe80::1", true},
		{"142.250.190.10", false},
		{"8.8.8.8", false},
		{"2607:f8b0:4005:80b::200e", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := IsPrivateOrSpecial(addr); got != tc.want {
			t.Errorf("IsPrivateOrSpecial(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}
