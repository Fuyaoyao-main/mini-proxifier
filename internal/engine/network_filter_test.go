package engine

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/windivert"
)

func buildIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 28)
	pkt[8] = 64
	pkt[9] = ipProtoUDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], 8)
	return pkt
}

func buildIPv6TCP(srcIP, dstIP [16]byte, srcPort, dstPort uint16, flags uint8) []byte {
	pkt := make([]byte, 60)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20)
	pkt[6] = ipProtoTCP
	pkt[7] = 64
	copy(pkt[8:24], srcIP[:])
	copy(pkt[24:40], dstIP[:])
	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	pkt[52] = 0x50
	pkt[53] = flags
	return pkt
}

func buildIPv6UDP(srcIP, dstIP [16]byte, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 48)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 8)
	pkt[6] = ipProtoUDP
	pkt[7] = 64
	copy(pkt[8:24], srcIP[:])
	copy(pkt[24:40], dstIP[:])
	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	binary.BigEndian.PutUint16(pkt[44:46], 8)
	return pkt
}

func makeNetAddr(isV6, outbound, loopback bool) windivert.Address {
	var a windivert.Address
	a.Flags = uint32(windivert.LayerNetwork)
	if outbound {
		a.SetOutbound(true)
	}
	if loopback {
		a.SetLoopback(true)
	}
	if isV6 {
		a.Flags |= (1 << 20)
	}
	return a
}

func TestBuildNetworkFilterStructure(t *testing.T) {
	dual := buildNetworkFilter(true)
	v4Only := buildNetworkFilter(false)

	for _, required := range []string{
		"outbound and !loopback",
		"ip.SrcAddr != 0.0.0.0",
		"ip.DstAddr != 0.0.0.0",
		"ip.DstAddr < 224.0.0.0",
		"169.254.0.0",
		"169.254.255.255",
		"udp.DstPort != 67",
		"udp.DstPort != 68",
		"udp.SrcPort != 67",
		"udp.SrcPort != 68",
		"udp.DstPort != 546",
		"udp.DstPort != 547",
		"udp.SrcPort != 546",
		"udp.SrcPort != 547",
		"udp.DstPort != 137",
		"udp.DstPort != 138",
		"udp.DstPort != 1900",
		"udp.DstPort != 5353",
		"udp.DstPort != 5355",
	} {
		if !strings.Contains(dual, required) {
			t.Errorf("dual-stack filter missing %q: %s", required, dual)
		}
		if !strings.Contains(v4Only, required) {
			t.Errorf("ipv4-only filter missing %q: %s", required, v4Only)
		}
	}

	if !strings.Contains(dual, "ipv6.DstAddr < fe80::") || !strings.Contains(dual, "ipv6.SrcAddr < fe80::") {
		t.Errorf("dual-stack filter missing IPv6 link-local/multicast guard: %s", dual)
	}
	if strings.Contains(v4Only, "ipv6") {
		t.Errorf("ipv4-only filter must not contain ipv6 terms: %s", v4Only)
	}
}

func TestIsBypassedLocalUDPDefenseInDepth(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.UnresolvedOwnerPolicy = config.UnresolvedOwnerBlock
	cfg.Rules = []config.Rule{
		{Name: "BlockAll", Processes: []string{"*"}, Action: config.ActionBlock},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		u    UDPPacketInfo
	}{
		{
			name: "DHCPv4 Discover",
			u: UDPPacketInfo{
				SrcIP:   netip.MustParseAddr("0.0.0.0"),
				DstIP:   netip.MustParseAddr("255.255.255.255"),
				SrcPort: 68,
				DstPort: 67,
			},
		},
		{
			name: "DHCPv4 Server Reply SrcPort 67",
			u: UDPPacketInfo{
				SrcIP:   netip.MustParseAddr("192.168.80.254"),
				DstIP:   netip.MustParseAddr("192.168.80.1"),
				SrcPort: 67,
				DstPort: 50000,
			},
		},
		{
			name: "DHCPv6 SrcPort 546",
			u: UDPPacketInfo{
				IsIPv6:  true,
				SrcIP:   netip.MustParseAddr("2001:db8::1"),
				DstIP:   netip.MustParseAddr("2001:db8::2"),
				SrcPort: 546,
				DstPort: 50000,
			},
		},
		{
			name: "Unspecified SrcIP",
			u: UDPPacketInfo{
				SrcIP:   netip.MustParseAddr("0.0.0.0"),
				DstIP:   netip.MustParseAddr("192.168.80.2"),
				SrcPort: 50000,
				DstPort: 9999,
			},
		},
	}

	for _, tc := range cases {
		dec := decideUDP(cfg, tc.u, true, 100, false, proc.Info{PID: 100, Name: "svchost.exe"}, nil)
		if dec.Kind != udpActionDirect {
			t.Errorf("%s: decideUDP returned %+v, want udpActionDirect", tc.name, dec)
		}
	}
}

func TestBuildNetworkFilterWinDivertEval(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	dllPath, _, err := windivert.CheckDriverFiles(repoRoot)
	if err != nil {
		t.Skipf("WinDivert binaries unavailable in %s (%v); skipping live WinDivert filter evaluation", repoRoot, err)
	}
	if err := windivert.Init(dllPath); err != nil {
		t.Fatalf("windivert.Init(%q): %v", dllPath, err)
	}

	dualFilter := buildNetworkFilter(true)
	v4Filter := buildNetworkFilter(false)

	if err := windivert.CompileFilter(dualFilter, windivert.LayerNetwork); err != nil {
		t.Fatalf("dual-stack filter failed WinDivertHelperCompileFilter: %v\nfilter: %s", err, dualFilter)
	}
	if err := windivert.CompileFilter(v4Filter, windivert.LayerNetwork); err != nil {
		t.Fatalf("ipv4-only filter failed WinDivertHelperCompileFilter: %v\nfilter: %s", err, v4Filter)
	}

	v4 := func(s string) [4]byte { return netip.MustParseAddr(s).As4() }
	v6 := func(s string) [16]byte { return netip.MustParseAddr(s).As16() }

	cases := []struct {
		name     string
		pkt      []byte
		addr     windivert.Address
		wantDual bool
		wantV4   bool
	}{
		// --- Interface-scoped / DHCP / Broadcast / Multicast / Link-Local: MUST BYPASS ---
		{
			name:     "IPv4 DHCP Discover (0.0.0.0:68 -> 255.255.255.255:67)",
			pkt:      buildIPv4UDP(v4("0.0.0.0"), v4("255.255.255.255"), 68, 67),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 VMnet8 DHCP Renew Broadcast (192.168.80.1:68 -> 255.255.255.255:67)",
			pkt:      buildIPv4UDP(v4("192.168.80.1"), v4("255.255.255.255"), 68, 67),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 DHCP Unicast Renew (192.168.80.1:68 -> 192.168.80.254:67)",
			pkt:      buildIPv4UDP(v4("192.168.80.1"), v4("192.168.80.254"), 68, 67),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 DHCP Server Reply (192.168.80.254:67 -> 192.168.80.1:68)",
			pkt:      buildIPv4UDP(v4("192.168.80.254"), v4("192.168.80.1"), 67, 68),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Non-DHCP Limited Broadcast",
			pkt:      buildIPv4UDP(v4("192.168.80.1"), v4("255.255.255.255"), 50000, 9999),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Multicast mDNS",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("224.0.0.251"), 5353, 5353),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Multicast SSDP",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("239.255.255.250"), 51234, 1900),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Multicast Arbitrary Port",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("224.0.0.1"), 51234, 12345),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Class E Reserved",
			pkt:      buildIPv4TCP(v4("192.168.1.10"), v4("240.0.0.1"), 51234, 80, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Unicast NetBIOS 137",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("192.168.1.255"), 137, 137),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Unicast NetBIOS 138",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("192.168.1.255"), 138, 138),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Unicast SSDP 1900",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("192.168.1.1"), 51234, 1900),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Unicast LLMNR 5355",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("192.168.1.1"), 51234, 5355),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 APIPA Link-Local UDP",
			pkt:      buildIPv4UDP(v4("169.254.87.222"), v4("169.254.1.1"), 50000, 53),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 APIPA Link-Local TCP",
			pkt:      buildIPv4TCP(v4("169.254.87.222"), v4("169.254.0.1"), 50000, 80, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Unspecified Src TCP",
			pkt:      buildIPv4TCP(v4("0.0.0.0"), v4("1.1.1.1"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv4 Unspecified Dst UDP",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("0.0.0.0"), 50000, 53),
			addr:     makeNetAddr(false, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 DHCPv6 Solicit (fe80::1:546 -> ff02::1:2:547)",
			pkt:      buildIPv6UDP(v6("fe80::1"), v6("ff02::1:2"), 546, 547),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 DHCPv6 Unicast (2001:db8::1:546 -> 2001:db8::2:547)",
			pkt:      buildIPv6UDP(v6("2001:db8::1"), v6("2001:db8::2"), 546, 547),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 Link-Local TCP",
			pkt:      buildIPv6TCP(v6("fe80::1"), v6("fe80::2"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 Link-Local Src to Global Dst",
			pkt:      buildIPv6TCP(v6("fe80::1"), v6("2606:4700::1111"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 Multicast mDNS",
			pkt:      buildIPv6UDP(v6("2001:db8::1"), v6("ff02::fb"), 5353, 5353),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 Multicast Arbitrary Port",
			pkt:      buildIPv6UDP(v6("2001:db8::1"), v6("ff05::1"), 50000, 12345),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "IPv6 Unspecified Src",
			pkt:      buildIPv6TCP(v6("::"), v6("2606:4700::1111"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(true, true, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "Inbound IPv4 TCP Ignored",
			pkt:      buildIPv4TCP(v4("142.250.190.10"), v4("192.168.1.10"), 443, 50000, TCPFlagSYN|TCPFlagACK),
			addr:     makeNetAddr(false, false, false),
			wantDual: false, wantV4: false,
		},
		{
			name:     "Loopback IPv4 TCP Ignored",
			pkt:      buildIPv4TCP(v4("127.0.0.1"), v4("127.0.0.1"), 50000, 7892, TCPFlagSYN),
			addr:     makeNetAddr(false, true, true),
			wantDual: false, wantV4: false,
		},

		// --- Normal Unicast Traffic: MUST CAPTURE ---
		{
			name:     "IPv4 Public TCP HTTPS",
			pkt:      buildIPv4TCP(v4("192.168.1.10"), v4("142.250.190.10"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Private TCP SSH (VMnet8)",
			pkt:      buildIPv4TCP(v4("192.168.80.1"), v4("192.168.80.128"), 50000, 22, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 LAN Router DNS UDP:53",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("192.168.1.1"), 50000, 53),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Public DNS UDP:53",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("8.8.8.8"), 50000, 53),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Public QUIC UDP:443",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("142.250.190.10"), 50000, 443),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Public WebRTC UDP:19302",
			pkt:      buildIPv4UDP(v4("192.168.1.10"), v4("8.8.4.4"), 50000, 19302),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Boundary Just Below APIPA (169.253.255.255)",
			pkt:      buildIPv4TCP(v4("192.168.1.10"), v4("169.253.255.255"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Boundary Just Above APIPA (169.255.0.0)",
			pkt:      buildIPv4TCP(v4("192.168.1.10"), v4("169.255.0.0"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 Boundary Just Below Multicast (223.255.255.255)",
			pkt:      buildIPv4TCP(v4("192.168.1.10"), v4("223.255.255.255"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv4 TCP Port 67 Still Captured (Not UDP DHCP)",
			pkt:      buildIPv4TCP(v4("192.168.1.10"), v4("93.184.216.34"), 50000, 67, TCPFlagSYN),
			addr:     makeNetAddr(false, true, false),
			wantDual: true, wantV4: true,
		},
		{
			name:     "IPv6 Global Unicast TCP HTTPS",
			pkt:      buildIPv6TCP(v6("2001:db8::1"), v6("2606:4700::1111"), 50000, 443, TCPFlagSYN),
			addr:     makeNetAddr(true, true, false),
			wantDual: true, wantV4: false,
		},
		{
			name:     "IPv6 ULA LAN DNS UDP:53",
			pkt:      buildIPv6UDP(v6("fd00::10"), v6("fd00::1"), 50000, 53),
			addr:     makeNetAddr(true, true, false),
			wantDual: true, wantV4: false,
		},
		{
			name:     "IPv6 Global QUIC UDP:443",
			pkt:      buildIPv6UDP(v6("2001:db8::1"), v6("2606:4700::1111"), 50000, 443),
			addr:     makeNetAddr(true, true, false),
			wantDual: true, wantV4: false,
		},
		{
			name:     "IPv6 Global WebRTC UDP:19302",
			pkt:      buildIPv6UDP(v6("2001:db8::1"), v6("2606:4700::1111"), 50000, 19302),
			addr:     makeNetAddr(true, true, false),
			wantDual: true, wantV4: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addrCopy := tc.addr
			gotDual, err := windivert.EvalFilter(dualFilter, tc.pkt, &addrCopy)
			if err != nil {
				t.Fatalf("EvalFilter(dual) error: %v", err)
			}
			if gotDual != tc.wantDual {
				t.Errorf("EvalFilter(dual) = %v, want %v", gotDual, tc.wantDual)
			}

			addrCopy = tc.addr
			gotV4, err := windivert.EvalFilter(v4Filter, tc.pkt, &addrCopy)
			if err != nil {
				t.Fatalf("EvalFilter(ipv4) error: %v", err)
			}
			if gotV4 != tc.wantV4 {
				t.Errorf("EvalFilter(ipv4) = %v, want %v", gotV4, tc.wantV4)
			}
		})
	}
}
