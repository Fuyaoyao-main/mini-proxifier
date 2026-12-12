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

// NATKey uniquely identifies an active redirected TCP stream on both forward and reverse paths.
// Forward: client(ClientIP:ClientPort) -> remote(OrigDstIP:OrigDstPort)
// Reverse: proxy(ClientIP:redirectPort) -> remote-alias(OrigDstIP:ClientPort)
type NATKey struct {
	ClientIP   netip.Addr
	ClientPort uint16
}

type NATEntry struct {
	OrigDstIP   netip.Addr
	OrigDstPort uint16
	PID         uint32
	ProcName    string
	ProcPath    string
	RuleName    string
	ProxyKey    string
	Proxy       config.ProxyConfig
	Active      bool
	LastSeen    time.Time
	ClosedAt    time.Time
}

type NATTable struct {
	mu      sync.RWMutex
	entries map[NATKey]*NATEntry
}

func NewNATTable() *NATTable {
	return &NATTable{
		entries: make(map[NATKey]*NATEntry, 256),
	}
}

func (t *NATTable) Get(key NATKey) (*NATEntry, bool) {
	t.mu.RLock()
	e, ok := t.entries[key]
	t.mu.RUnlock()
	return e, ok
}

func (t *NATTable) Put(key NATKey, entry *NATEntry) {
	t.mu.Lock()
	entry.LastSeen = time.Now()
	t.entries[key] = entry
	t.mu.Unlock()
}

func (t *NATTable) Touch(key NATKey) {
	t.mu.Lock()
	if e, ok := t.entries[key]; ok {
		e.LastSeen = time.Now()
	}
	t.mu.Unlock()
}

func (t *NATTable) MarkActive(key NATKey) {
	t.mu.Lock()
	if e, ok := t.entries[key]; ok {
		e.Active = true
		e.ClosedAt = time.Time{}
		e.LastSeen = time.Now()
	}
	t.mu.Unlock()
}

func (t *NATTable) MarkInactiveClosed(key NATKey) {
	t.mu.Lock()
	if e, ok := t.entries[key]; ok {
		e.Active = false
		e.ClosedAt = time.Now()
	}
	t.mu.Unlock()
}

func (t *NATTable) MarkClosed(key NATKey) {
	t.mu.Lock()
	if e, ok := t.entries[key]; ok {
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
		// Never evict a NAT entry while handleRedirectedConn still owns the live socket;
		// evicting it early prevents subsequent FIN/RST/data packets from reflecting back
		// to the local redirect listener and turns the connection into a permanent zombie.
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
