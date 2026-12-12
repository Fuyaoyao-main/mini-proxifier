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

func TestParseUDPPacketIPv4AndIPv6(t *testing.T) {
	// IPv4 UDP packet: 192.168.1.10:55123 -> 142.250.190.10:443
	v4 := make([]byte, 28)
	v4[0] = 0x45
	v4[9] = 17 // UDP
	copy(v4[12:16], []byte{192, 168, 1, 10})
	copy(v4[16:20], []byte{142, 250, 190, 10})
	binary.BigEndian.PutUint16(v4[20:22], 55123)
	binary.BigEndian.PutUint16(v4[22:24], 443)

	u4, ok := ParseUDPPacket(v4)
	if !ok || u4.IsIPv6 || u4.SrcIP.String() != "192.168.1.10" || u4.DstIP.String() != "142.250.190.10" || u4.SrcPort != 55123 || u4.DstPort != 443 {
		t.Fatalf("unexpected IPv4 ParseUDPPacket: %+v ok=%v", u4, ok)
	}

	// IPv6 UDP packet
	v6 := make([]byte, 48)
	v6[0] = 0x60
	v6[6] = 17 // UDP
	src6 := netip.MustParseAddr("2001:db8::1").As16()
	dst6 := netip.MustParseAddr("2607:f8b0:4005:80b::200e").As16()
	copy(v6[8:24], src6[:])
	copy(v6[24:40], dst6[:])
	binary.BigEndian.PutUint16(v6[40:42], 60000)
	binary.BigEndian.PutUint16(v6[42:44], 443)

	u6, ok := ParseUDPPacket(v6)
	if !ok || !u6.IsIPv6 || u6.SrcPort != 60000 || u6.DstPort != 443 || u6.DstIP.String() != "2607:f8b0:4005:80b::200e" {
		t.Fatalf("unexpected IPv6 ParseUDPPacket: %+v ok=%v", u6, ok)
	}

	// TCP packet must not parse as UDP
	tcp := buildIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{1, 1, 1, 1}, 12345, 443, TCPFlagSYN)
	if _, ok := ParseUDPPacket(tcp); ok {
		t.Fatal("TCP packet unexpectedly parsed as UDP")
	}
}

func TestParseIPv6WithExtensionHeaders(t *testing.T) {
	// IPv6 (40B) + Hop-by-Hop ext (8B) + Destination Options ext (8B) + TCP (20B) = 76B
	pkt := make([]byte, 76)
	pkt[0] = 0x60
	pkt[6] = 0 // NextHeader = Hop-by-Hop
	src6 := netip.MustParseAddr("2001:db8::10").As16()
	dst6 := netip.MustParseAddr("2606:4700::1111").As16()
	copy(pkt[8:24], src6[:])
	copy(pkt[24:40], dst6[:])
	// Hop-by-Hop at offset 40: NextHeader=60 (DestOpts), HdrExtLen=0 (8 bytes)
	pkt[40] = 60
	pkt[41] = 0
	// DestOpts at offset 48: NextHeader=6 (TCP), HdrExtLen=0 (8 bytes)
	pkt[48] = 6
	pkt[49] = 0
	// TCP at offset 56
	binary.BigEndian.PutUint16(pkt[56:58], 51000)
	binary.BigEndian.PutUint16(pkt[58:60], 443)
	pkt[56+13] = TCPFlagSYN

	info, ok := ParseTCPPacket(pkt)
	if !ok || !info.IsIPv6 || info.TCPOff != 56 || info.SrcPort != 51000 || info.DstPort != 443 || info.TCPFlags != TCPFlagSYN {
		t.Fatalf("failed to parse IPv6 TCP with extension headers: %+v ok=%v", info, ok)
	}

	// Same extension chain carrying UDP:53 at offset 56 (8B UDP + 4B payload)
	upkt := make([]byte, 68)
	copy(upkt[:56], pkt[:56])
	upkt[48] = 17 // NextHeader = UDP
	binary.BigEndian.PutUint16(upkt[56:58], 52000)
	binary.BigEndian.PutUint16(upkt[58:60], 53)
	binary.BigEndian.PutUint16(upkt[60:62], 12)

	uinfo, ok := ParseUDPPacket(upkt)
	if !ok || !uinfo.IsIPv6 || uinfo.UDPOff != 56 || uinfo.PayloadOff != 64 || uinfo.PayloadLen != 4 || uinfo.DstPort != 53 {
		t.Fatalf("failed to parse IPv6 UDP with extension headers: %+v ok=%v", uinfo, ok)
	}
}
