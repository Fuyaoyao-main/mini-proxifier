package engine

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"mini-proxifier/internal/config"
)

const (
	TCPFlagFIN uint8 = 0x01
	TCPFlagSYN uint8 = 0x02
	TCPFlagRST uint8 = 0x04
	TCPFlagPSH uint8 = 0x08
	TCPFlagACK uint8 = 0x10
)

// PacketInfo holds parsed IPv4/IPv6 + TCP header metadata and offsets for in-place reflection.
type PacketInfo struct {
	IsIPv6   bool
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcPort  uint16
	DstPort  uint16
	TCPFlags uint8
	TCPOff   int
}

// ParseTCPPacket parses an IPv4 or IPv6 TCP packet without allocating.
func ParseTCPPacket(pkt []byte) (PacketInfo, bool) {
	if len(pkt) < 40 {
		return PacketInfo{}, false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+20 {
			return PacketInfo{}, false
		}
		if pkt[9] != 6 { // IPPROTO_TCP
			return PacketInfo{}, false
		}
		var src4, dst4 [4]byte
		copy(src4[:], pkt[12:16])
		copy(dst4[:], pkt[16:20])
		tcp := pkt[ihl:]
		return PacketInfo{
			IsIPv6:   false,
			SrcIP:    netip.AddrFrom4(src4),
			DstIP:    netip.AddrFrom4(dst4),
			SrcPort:  binary.BigEndian.Uint16(tcp[0:2]),
			DstPort:  binary.BigEndian.Uint16(tcp[2:4]),
			TCPFlags: tcp[13],
			TCPOff:   ihl,
		}, true

	case 6:
		proto, l4Off, ok := skipIPv6Extensions(pkt)
		if !ok || proto != 6 || len(pkt) < l4Off+20 {
			return PacketInfo{}, false
		}
		var src16, dst16 [16]byte
		copy(src16[:], pkt[8:24])
		copy(dst16[:], pkt[24:40])
		tcp := pkt[l4Off:]
		return PacketInfo{
			IsIPv6:   true,
			SrcIP:    netip.AddrFrom16(src16),
			DstIP:    netip.AddrFrom16(dst16),
			SrcPort:  binary.BigEndian.Uint16(tcp[0:2]),
			DstPort:  binary.BigEndian.Uint16(tcp[2:4]),
			TCPFlags: tcp[13],
			TCPOff:   l4Off,
		}, true

	default:
		return PacketInfo{}, false
	}
}

// UDPPacketInfo holds parsed IPv4/IPv6 + UDP header metadata.
type UDPPacketInfo struct {
	IsIPv6     bool
	SrcIP      netip.Addr
	DstIP      netip.Addr
	SrcPort    uint16
	DstPort    uint16
	UDPOff     int
	PayloadOff int
	PayloadLen int
}

// ParseUDPPacket parses an IPv4 or IPv6 UDP packet without allocating.
func ParseUDPPacket(pkt []byte) (UDPPacketInfo, bool) {
	if len(pkt) < 28 {
		return UDPPacketInfo{}, false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			return UDPPacketInfo{}, false
		}
		if pkt[9] != 17 { // IPPROTO_UDP
			return UDPPacketInfo{}, false
		}
		var src4, dst4 [4]byte
		copy(src4[:], pkt[12:16])
		copy(dst4[:], pkt[16:20])
		udp := pkt[ihl:]
		udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
		payloadOff := ihl + 8
		payloadLen := len(pkt) - payloadOff
		if udpLen >= 8 && udpLen-8 < payloadLen {
			payloadLen = udpLen - 8
		}
		return UDPPacketInfo{
			IsIPv6:     false,
			SrcIP:      netip.AddrFrom4(src4),
			DstIP:      netip.AddrFrom4(dst4),
			SrcPort:    binary.BigEndian.Uint16(udp[0:2]),
			DstPort:    binary.BigEndian.Uint16(udp[2:4]),
			UDPOff:     ihl,
			PayloadOff: payloadOff,
			PayloadLen: payloadLen,
		}, true

	case 6:
		proto, l4Off, ok := skipIPv6Extensions(pkt)
		if !ok || proto != 17 || len(pkt) < l4Off+8 {
			return UDPPacketInfo{}, false
		}
		var src16, dst16 [16]byte
		copy(src16[:], pkt[8:24])
		copy(dst16[:], pkt[24:40])
		udp := pkt[l4Off:]
		udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
		payloadOff := l4Off + 8
		payloadLen := len(pkt) - payloadOff
		if udpLen >= 8 && udpLen-8 < payloadLen {
			payloadLen = udpLen - 8
		}
		return UDPPacketInfo{
			IsIPv6:     true,
			SrcIP:      netip.AddrFrom16(src16),
			DstIP:      netip.AddrFrom16(dst16),
			SrcPort:    binary.BigEndian.Uint16(udp[0:2]),
			DstPort:    binary.BigEndian.Uint16(udp[2:4]),
			UDPOff:     l4Off,
			PayloadOff: payloadOff,
			PayloadLen: payloadLen,
		}, true

	default:
		return UDPPacketInfo{}, false
	}
}

// skipIPv6Extensions walks standard IPv6 extension headers (Hop-by-Hop, Routing,
// Fragment first-fragment, Destination Options) to locate the upper-layer protocol and offset.
func skipIPv6Extensions(pkt []byte) (proto uint8, off int, ok bool) {
	if len(pkt) < 40 || (pkt[0]>>4) != 6 {
		return 0, 0, false
	}
	next := pkt[6]
	off = 40
	for hops := 0; hops < 8; hops++ {
		switch next {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if off+2 > len(pkt) {
				return 0, 0, false
			}
			extLen := (int(pkt[off+1]) + 1) * 8
			if off+extLen > len(pkt) {
				return 0, 0, false
			}
			next = pkt[off]
			off += extLen
		case 44: // Fragment header (fixed 8 bytes)
			if off+8 > len(pkt) {
				return 0, 0, false
			}
			fragOff := binary.BigEndian.Uint16(pkt[off+2:off+4]) & 0xFFF8
			if fragOff != 0 {
				// Non-initial fragment does not carry an L4 header.
				return 0, 0, false
			}
			next = pkt[off]
			off += 8
		default:
			return next, off, off <= len(pkt)
		}
	}
	return 0, 0, false
}

// ReflectForward rewrites an outbound client->remote packet into an inbound remote->localProxy packet
// following the canonical WinDivert streamdump reflection pattern:
//   srcIP:srcPort -> dstIP:dstPort  becomes  dstIP:srcPort -> srcIP:redirectPort
func ReflectForward(pkt []byte, info PacketInfo, redirectPort uint16) {
	swapIPs(pkt, info.IsIPv6)
	binary.BigEndian.PutUint16(pkt[info.TCPOff+2:info.TCPOff+4], redirectPort)
}

// ReflectReverse rewrites an outbound localProxy->client reply packet into an inbound remote->client packet:
//   srcIP:redirectPort -> dstIP:clientPort  becomes  dstIP:origDstPort -> srcIP:clientPort
func ReflectReverse(pkt []byte, info PacketInfo, origDstPort uint16) {
	swapIPs(pkt, info.IsIPv6)
	binary.BigEndian.PutUint16(pkt[info.TCPOff:info.TCPOff+2], origDstPort)
}

func swapIPs(pkt []byte, isV6 bool) {
	if !isV6 {
		var tmp [4]byte
		copy(tmp[:], pkt[12:16])
		copy(pkt[12:16], pkt[16:20])
		copy(pkt[16:20], tmp[:])
		return
	}
	var tmp [16]byte
	copy(tmp[:], pkt[8:24])
	copy(pkt[8:24], pkt[24:40])
	copy(pkt[24:40], tmp[:])
}

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// IsPrivateOrSpecial reports whether ip is loopback, link-local, multicast, broadcast, unspecified, or RFC1918/ULA private.
func IsPrivateOrSpecial(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip == ipv4Broadcast
}

// IsLocalControlUDPPort reports whether port belongs to LAN control/discovery protocols
// that must never be dropped or hijacked (DHCP, DHCPv6, NetBIOS, SSDP, mDNS, LLMNR).
func IsLocalControlUDPPort(port uint16) bool {
	switch port {
	case 67, 68, 137, 138, 546, 547, 1900, 5353, 5355:
		return true
	default:
		return false
	}
}

// IsDHCPUDPPort reports whether port is a DHCPv4 or DHCPv6 client/server port.
func IsDHCPUDPPort(port uint16) bool {
	switch port {
	case 67, 68, 546, 547:
		return true
	default:
		return false
	}
}

// NATKey identifies the reflected client endpoint (ClientIP:ClientPort).
// Combined with OrigDstIP verification and a unique per-connection generation token (Gen),
// reverse reflection, accept claiming, and deferred close cannot alias across reused ports.
type NATKey struct {
	ClientIP   netip.Addr
	ClientPort uint16
}

type NATEntry struct {
	Gen         uint64
	OrigDstIP   netip.Addr
	OrigDstPort uint16
	PID         uint32
	ProcName    string
	ProcPath    string
	RuleName    string
	ProxyKey    string
	Proxy       config.ProxyConfig
	IsSystemDNS bool
	Active      bool
	LastSeen    time.Time
	ClosedAt    time.Time
}

// NATTable stores redirected TCP flows and only ever returns value snapshots so
// callers never read mutable fields outside the lock.
type NATTable struct {
	mu      sync.RWMutex
	nextGen uint64
	entries map[NATKey]*NATEntry
}

func NewNATTable() *NATTable {
	return &NATTable{
		entries: make(map[NATKey]*NATEntry, 256),
	}
}

// Put inserts or replaces an entry for key and assigns it a unique monotonic generation ID.
func (t *NATTable) Put(key NATKey, entry NATEntry) uint64 {
	t.mu.Lock()
	t.nextGen++
	gen := t.nextGen
	cp := entry
	cp.Gen = gen
	cp.LastSeen = time.Now()
	cp.Active = false
	cp.ClosedAt = time.Time{}
	t.entries[key] = &cp
	t.mu.Unlock()
	return gen
}

// GetSnapshot returns a race-free value copy of the entry for key.
func (t *NATTable) GetSnapshot(key NATKey) (NATEntry, bool) {
	t.mu.RLock()
	e, ok := t.entries[key]
	if !ok {
		t.mu.RUnlock()
		return NATEntry{}, false
	}
	snap := *e
	t.mu.RUnlock()
	return snap, true
}

// LookupReverse validates both key AND origDstIP atomically under lock for the return path
// from our local redirect listener, touching LastSeen and marking ClosedAt on FIN/RST.
func (t *NATTable) LookupReverse(clientIP netip.Addr, clientPort uint16, origDstIP netip.Addr, isFinOrRst bool) (NATEntry, bool) {
	key := NATKey{ClientIP: clientIP.Unmap(), ClientPort: clientPort}
	wantDst := origDstIP.Unmap()

	t.mu.Lock()
	e, ok := t.entries[key]
	if !ok || e.OrigDstIP.Unmap() != wantDst {
		t.mu.Unlock()
		return NATEntry{}, false
	}
	now := time.Now()
	e.LastSeen = now
	if isFinOrRst {
		e.ClosedAt = now
	}
	snap := *e
	t.mu.Unlock()
	return snap, true
}

// MatchForward atomically checks whether an outbound client packet belongs to an existing
// tracked NAT flow, updating timestamps/closed state inside the lock.
// If a new SYN arrives for a stale inactive/mismatched entry, that stale entry is evicted
// and evictedStale=true. Active entries for another destination are preserved until the
// new flow is classified.
func (t *NATTable) MatchForward(key NATKey, dstIP netip.Addr, dstPort uint16, isPureSYN, isFinOrRst bool) (matched bool, evictedStale bool) {
	wantDst := dstIP.Unmap()

	t.mu.Lock()
	defer t.mu.Unlock()

	e, ok := t.entries[key]
	if !ok {
		return false, false
	}
	if e.OrigDstIP.Unmap() == wantDst && e.OrigDstPort == dstPort && (!isPureSYN || e.Active || e.ClosedAt.IsZero()) {
		now := time.Now()
		e.LastSeen = now
		if isFinOrRst {
			e.ClosedAt = now
		}
		return true, false
	}
	if isPureSYN && !e.Active {
		delete(t.entries, key)
		return false, true
	}
	return false, false
}

// Claim atomically looks up key, verifies expectedOrigDstIP (when valid), marks the entry active,
// and returns a snapshot carrying its unique generation ID for safe deferred release.
func (t *NATTable) Claim(key NATKey, expectedOrigDstIP netip.Addr) (NATEntry, bool) {
	t.mu.Lock()
	e, ok := t.entries[key]
	if !ok {
		t.mu.Unlock()
		return NATEntry{}, false
	}
	if expectedOrigDstIP.IsValid() && e.OrigDstIP.Unmap() != expectedOrigDstIP.Unmap() {
		t.mu.Unlock()
		return NATEntry{}, false
	}
	e.Active = true
	e.ClosedAt = time.Time{}
	e.LastSeen = time.Now()
	snap := *e
	t.mu.Unlock()
	return snap, true
}

// MarkInactiveClosed releases key ONLY if its current generation matches gen,
// preventing a delayed close of an old connection from corrupting a new connection reusing the port.
func (t *NATTable) MarkInactiveClosed(key NATKey, gen uint64) bool {
	t.mu.Lock()
	e, ok := t.entries[key]
	if !ok || e.Gen != gen {
		t.mu.Unlock()
		return false
	}
	e.Active = false
	e.ClosedAt = time.Now()
	t.mu.Unlock()
	return true
}

// MarkClosed records ClosedAt if gen is 0 or matches the current entry's generation.
func (t *NATTable) MarkClosed(key NATKey, gen uint64) {
	t.mu.Lock()
	if e, ok := t.entries[key]; ok && (gen == 0 || e.Gen == gen) {
		e.ClosedAt = time.Now()
	}
	t.mu.Unlock()
}

func (t *NATTable) Delete(key NATKey) {
	t.mu.Lock()
	delete(t.entries, key)
	t.mu.Unlock()
}

func (t *NATTable) Sweep(now time.Time, closedGrace, idleTTL time.Duration) int {
	removed := 0
	t.mu.Lock()
	for k, e := range t.entries {
		// Never evict a NAT entry while handleRedirectedConn still owns the live socket.
		if e.Active {
			continue
		}
		if !e.ClosedAt.IsZero() && now.Sub(e.ClosedAt) > closedGrace {
			delete(t.entries, k)
			removed++
			continue
		}
		if now.Sub(e.LastSeen) > idleTTL {
			delete(t.entries, k)
			removed++
		}
	}
	t.mu.Unlock()
	return removed
}
