package proc

import (
	"encoding/binary"
	"net/netip"
	"unsafe"
)

const (
	udpTableOwnerPID = 1
)

var procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")

// LookupUDPOwnerPID queries Windows GetExtendedUdpTable to find the owning PID
// for a local UDP socket endpoint (used as a race-free fallback for QUIC/UDP 443 filtering).
func LookupUDPOwnerPID(isV6 bool, localIP netip.Addr, localPort uint16) (uint32, bool) {
	if isV6 {
		return lookupUDP6OwnerPID(localIP, localPort)
	}
	return lookupUDP4OwnerPID(localIP, localPort)
}

func lookupUDP4OwnerPID(localIP netip.Addr, localPort uint16) (uint32, bool) {
	buf, ok := getUDPTableBuffer(afInet)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	const rowSize = 12 // MIB_UDPROW_OWNER_PID: dwLocalAddr(4) + dwLocalPort(4) + dwOwningPid(4)
	if int(4+count*rowSize) > len(buf) {
		return 0, false
	}
	target4 := localIP.As4()
	var fallbackPID uint32
	hasFallback := false

	for i := uint32(0); i < count; i++ {
		off := 4 + i*rowSize
		rowPort := binary.BigEndian.Uint16(buf[off+4 : off+6])
		if rowPort != localPort {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+8 : off+12])
		var rowIP [4]byte
		copy(rowIP[:], buf[off:off+4])
		if rowIP == target4 {
			return pid, true
		}
		if rowIP == [4]byte{0, 0, 0, 0} {
			fallbackPID = pid
			hasFallback = true
		}
	}
	return fallbackPID, hasFallback
}

func lookupUDP6OwnerPID(localIP netip.Addr, localPort uint16) (uint32, bool) {
	buf, ok := getUDPTableBuffer(afInet6)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	const rowSize = 28 // MIB_UDP6ROW_OWNER_PID: ucLocalAddr(16) + dwLocalScopeId(4) + dwLocalPort(4) + dwOwningPid(4)
	if int(4+count*rowSize) > len(buf) {
		return 0, false
	}
	target16 := localIP.As16()
	var zero16 [16]byte
	var fallbackPID uint32
	hasFallback := false

	for i := uint32(0); i < count; i++ {
		off := 4 + i*rowSize
		rowPort := binary.BigEndian.Uint16(buf[off+20 : off+22])
		if rowPort != localPort {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+24 : off+28])
		var rowIP [16]byte
		copy(rowIP[:], buf[off:off+16])
		if rowIP == target16 {
			return pid, true
		}
		if rowIP == zero16 {
			fallbackPID = pid
			hasFallback = true
		}
	}
	return fallbackPID, hasFallback
}

func getUDPTableBuffer(family uint32) ([]byte, bool) {
	var size uint32 = 32768
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(family),
			uintptr(udpTableOwnerPID),
			0,
		)
		if r1 == 0 {
			return buf[:size], true
		}
		if r1 != errInsufficientBuffer {
			return nil, false
		}
		size += 8192
	}
	return nil, false
}
