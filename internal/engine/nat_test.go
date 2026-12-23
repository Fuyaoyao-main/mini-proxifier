package engine

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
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

func TestNATTablePreservesActiveMappingWhenSecondProxyFlowPuts(t *testing.T) {
	tbl := NewNATTable()
	clientIP := netip.MustParseAddr("192.168.1.10")
	key := NATKey{ClientIP: clientIP, ClientPort: 51000}
	dst1 := netip.MustParseAddr("142.250.190.10")
	dst2 := netip.MustParseAddr("1.1.1.1")

	gen1, ok := tbl.TryPut(key, NATEntry{
		OrigDstIP:   dst1,
		OrigDstPort: 443,
		RuleName:    "proxy-flow-1",
	})
	if !ok || gen1 == 0 {
		t.Fatalf("first TryPut failed: gen1=%d ok=%v", gen1, ok)
	}
	claimed1, ok := tbl.Claim(key, dst1)
	if !ok || !claimed1.Active || claimed1.Gen != gen1 || claimed1.OrigDstIP != dst1 {
		t.Fatalf("Claim(dst1) failed: %+v ok=%v", claimed1, ok)
	}

	// Second flow from same ClientIP:51000 to dst2:443 checks MatchForward, then calls TryPut/Put.
	if matched, evicted := tbl.MatchForward(key, dst2, 443, true, false); matched || evicted {
		t.Fatalf("MatchForward(dst2) before Put = (%v, %v), want (false, false)", matched, evicted)
	}
	gen2, ok := tbl.TryPut(key, NATEntry{
		OrigDstIP:   dst2,
		OrigDstPort: 443,
		RuleName:    "proxy-flow-2",
	})
	if !ok || gen2 <= gen1 {
		t.Fatalf("second TryPut(dst2) failed: gen2=%d gen1=%d ok=%v", gen2, gen1, ok)
	}

	// Both dst1 and dst2 must be simultaneously valid via LookupReverse, MatchForward, and GetSnapshotForDest.
	rev1, ok := tbl.LookupReverse(clientIP, 51000, dst1, false)
	if !ok || rev1.Gen != gen1 || rev1.OrigDstPort != 443 || !rev1.Active {
		t.Fatalf("LookupReverse(dst1) mismatch: %+v ok=%v", rev1, ok)
	}
	rev2, ok := tbl.LookupReverse(clientIP, 51000, dst2, false)
	if !ok || rev2.Gen != gen2 || rev2.OrigDstPort != 443 {
		t.Fatalf("LookupReverse(dst2) mismatch: %+v ok=%v", rev2, ok)
	}
	if matched, evicted := tbl.MatchForward(key, dst1, 443, false, false); !matched || evicted {
		t.Fatalf("MatchForward(dst1) = (%v, %v), want (true, false)", matched, evicted)
	}
	if matched, evicted := tbl.MatchForward(key, dst2, 443, false, false); !matched || evicted {
		t.Fatalf("MatchForward(dst2) = (%v, %v), want (true, false)", matched, evicted)
	}
	snap1, ok := tbl.GetSnapshotForDest(key, dst1)
	if !ok || snap1.Gen != gen1 || !snap1.Active {
		t.Fatalf("GetSnapshotForDest(dst1) = %+v ok=%v", snap1, ok)
	}
	snap2, ok := tbl.GetSnapshotForDest(key, dst2)
	if !ok || snap2.Gen != gen2 || snap2.Active {
		t.Fatalf("GetSnapshotForDest(dst2) = %+v ok=%v", snap2, ok)
	}

	// Claim dst2 and verify deterministic GetSnapshot selects active highest Gen.
	claimed2, ok := tbl.Claim(key, dst2)
	if !ok || !claimed2.Active || claimed2.Gen != gen2 || claimed2.OrigDstIP != dst2 {
		t.Fatalf("Claim(dst2) failed: %+v ok=%v", claimed2, ok)
	}
	bestSnap, ok := tbl.GetSnapshot(key)
	if !ok || bestSnap.Gen != gen2 || !bestSnap.Active {
		t.Fatalf("GetSnapshot(key) = %+v ok=%v, want active gen2=%d", bestSnap, ok, gen2)
	}

	// Releasing gen1 must only deactivate dst1 and leave active dst2 untouched.
	if !tbl.MarkInactiveClosed(key, gen1) {
		t.Fatalf("MarkInactiveClosed(gen1) returned false")
	}
	snap1After, ok := tbl.GetSnapshotForDest(key, dst1)
	if !ok || snap1After.Active || snap1After.ClosedAt.IsZero() {
		t.Fatalf("dst1 should be inactive and closed after MarkInactiveClosed(gen1): %+v ok=%v", snap1After, ok)
	}
	snap2After, ok := tbl.GetSnapshotForDest(key, dst2)
	if !ok || !snap2After.Active || !snap2After.ClosedAt.IsZero() {
		t.Fatalf("dst2 must remain active after MarkInactiveClosed(gen1): %+v ok=%v", snap2After, ok)
	}

	// Sweep should remove closed inactive dst1 while never evicting active dst2.
	removed := tbl.Sweep(time.Now().Add(time.Minute), time.Second, time.Second)
	if removed != 1 {
		t.Fatalf("Sweep removed = %d, want 1", removed)
	}
	if _, ok := tbl.GetSnapshotForDest(key, dst1); ok {
		t.Fatal("dst1 should have been swept")
	}
	if _, ok := tbl.GetSnapshotForDest(key, dst2); !ok {
		t.Fatal("active dst2 must survive Sweep")
	}
}

func TestNATTableRejectsOverwriteOfActiveSameDestSlot(t *testing.T) {
	tbl := NewNATTable()
	clientIP := netip.MustParseAddr("192.168.1.10")
	key := NATKey{ClientIP: clientIP, ClientPort: 51000}
	dst1 := netip.MustParseAddr("142.250.190.10")

	gen1 := tbl.Put(key, NATEntry{
		OrigDstIP:   dst1,
		OrigDstPort: 443,
		RuleName:    "active-443",
	})
	if gen1 == 0 {
		t.Fatal("initial Put returned gen 0")
	}
	if _, ok := tbl.Claim(key, dst1); !ok {
		t.Fatal("Claim(dst1) failed")
	}

	if genTry, ok := tbl.TryPut(key, NATEntry{
		OrigDstIP:   dst1,
		OrigDstPort: 8443,
		RuleName:    "conflict-8443",
	}); ok || genTry != 0 {
		t.Fatalf("TryPut on active same-dest slot = (%d, %v), want (0, false)", genTry, ok)
	}
	if genPut := tbl.Put(key, NATEntry{
		OrigDstIP:   dst1,
		OrigDstPort: 8443,
		RuleName:    "conflict-8443",
	}); genPut != 0 {
		t.Fatalf("Put on active same-dest slot = %d, want 0", genPut)
	}

	snap, ok := tbl.GetSnapshotForDest(key, dst1)
	if !ok || snap.Gen != gen1 || snap.OrigDstPort != 443 || !snap.Active || snap.RuleName != "active-443" {
		t.Fatalf("active dst1:443 mapping was damaged: %+v ok=%v", snap, ok)
	}
}

func TestNATTableInactiveReuseAndStaleGenerationRelease(t *testing.T) {
	tbl := NewNATTable()
	clientIP := netip.MustParseAddr("192.168.1.10")
	key := NATKey{ClientIP: clientIP, ClientPort: 51000}
	dst1 := netip.MustParseAddr("142.250.190.10")

	gen1 := tbl.Put(key, NATEntry{
		OrigDstIP:   dst1,
		OrigDstPort: 443,
		RuleName:    "old-443",
	})
	if gen1 == 0 {
		t.Fatal("initial Put returned gen 0")
	}
	if _, ok := tbl.Claim(key, dst1); !ok {
		t.Fatal("Claim(dst1) for gen1 failed")
	}
	if !tbl.MarkInactiveClosed(key, gen1) {
		t.Fatal("MarkInactiveClosed(gen1) failed")
	}

	gen2 := tbl.Put(key, NATEntry{
		OrigDstIP:   dst1,
		OrigDstPort: 8443,
		RuleName:    "new-8443",
	})
	if gen2 <= gen1 {
		t.Fatalf("Put after inactive release returned gen2=%d (gen1=%d)", gen2, gen1)
	}
	claimed2, ok := tbl.Claim(key, dst1)
	if !ok || !claimed2.Active || claimed2.Gen != gen2 || claimed2.OrigDstPort != 8443 {
		t.Fatalf("Claim(dst1) for gen2 failed: %+v ok=%v", claimed2, ok)
	}

	// Delayed release for stale gen1 must return false and not affect gen2.
	if tbl.MarkInactiveClosed(key, gen1) {
		t.Fatal("stale MarkInactiveClosed(gen1) unexpectedly returned true")
	}
	snap, ok := tbl.GetSnapshotForDest(key, dst1)
	if !ok || snap.Gen != gen2 || !snap.Active || snap.OrigDstPort != 8443 || !snap.ClosedAt.IsZero() {
		t.Fatalf("gen2 mapping was damaged by stale gen1 release: %+v ok=%v", snap, ok)
	}
}

func TestNATConcurrentMultiDestOperations(t *testing.T) {
	tbl := NewNATTable()
	clientIP := netip.MustParseAddr("10.0.0.5")
	key := NATKey{ClientIP: clientIP, ClientPort: 52000}
	dsts := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("9.9.9.9"),
		netip.MustParseAddr("142.250.190.10"),
	}

	var wg sync.WaitGroup
	for _, dst := range dsts {
		dst := dst
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				gen, ok := tbl.TryPut(key, NATEntry{
					OrigDstIP:   dst,
					OrigDstPort: 443,
				})
				if !ok || gen == 0 {
					t.Errorf("TryPut(%s) failed unexpectedly", dst)
					return
				}
				if _, ok := tbl.Claim(key, dst); !ok {
					t.Errorf("Claim(%s) failed unexpectedly", dst)
					return
				}
				_, _ = tbl.LookupReverse(clientIP, 52000, dst, false)
				_, _ = tbl.MatchForward(key, dst, 443, false, false)
				_, _ = tbl.GetSnapshotForDest(key, dst)
				_, _ = tbl.GetSnapshot(key)
				if !tbl.MarkInactiveClosed(key, gen) {
					t.Errorf("MarkInactiveClosed(%s, %d) failed", dst, gen)
					return
				}
			}
		}()
	}
	wg.Wait()

	tbl.Sweep(time.Now().Add(time.Minute), time.Second, time.Second)
	if _, ok := tbl.GetSnapshot(key); ok {
		t.Fatal("expected all inactive entries to be swept")
	}
}
