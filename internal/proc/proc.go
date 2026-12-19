package proc

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	processQueryLimitedInformation = 0x1000
	afInet                         = 2
	afInet6                        = 23
	tcpTableOwnerPIDAll            = 5
	mibTCPStateListen              = 2
	errInsufficientBuffer          = 122
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procQueryFullProcessName = kernel32.NewProc("QueryFullProcessImageNameW")

	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")

	shell32           = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin = shell32.NewProc("IsUserAnAdmin")
)

// Info holds resolved process metadata.
type Info struct {
	PID  uint32
	Name string
	Path string
}

type cachedProc struct {
	info      Info
	expiresAt time.Time
}

// Resolver caches PID -> (Name, FullPath) lookups to avoid repeated Win32 syscalls.
type Resolver struct {
	mu    sync.RWMutex
	cache map[uint32]cachedProc
	ttl   time.Duration
}

func NewResolver() *Resolver {
	return &Resolver{
		cache: make(map[uint32]cachedProc, 256),
		ttl:   15 * time.Second,
	}
}

func (r *Resolver) Lookup(pid uint32) Info {
	if pid == 0 {
		return Info{PID: 0, Name: "SystemIdle"}
	}
	if pid == 4 {
		return Info{PID: 4, Name: "System"}
	}

	now := time.Now()
	r.mu.RLock()
	if c, ok := r.cache[pid]; ok && now.Before(c.expiresAt) {
		r.mu.RUnlock()
		return c.info
	}
	r.mu.RUnlock()

	info := queryProcessInfo(pid)
	// Only cache resolved process names; transient OpenProcess failures on newly spawned
	// processes must not poison the cache for 15s and cause managed apps to fail-open.
	if info.Name != "" {
		r.mu.Lock()
		r.cache[pid] = cachedProc{
			info:      info,
			expiresAt: now.Add(r.ttl),
		}
		if len(r.cache) > 2048 {
			for k, v := range r.cache {
				if now.After(v.expiresAt) {
					delete(r.cache, k)
				}
			}
		}
		r.mu.Unlock()
	}
	return info
}

func queryProcessInfo(pid uint32) Info {
	if info, ok := queryProcessInfoOpenProcess(pid); ok {
		return info
	}
	if fullPath := queryProcessImagePathByNt(pid); fullPath != "" {
		name := filepath.Base(fullPath)
		if name != "" && name != "." && name != string(filepath.Separator) {
			return Info{
				PID:  pid,
				Name: name,
				Path: fullPath,
			}
		}
	}
	return Info{PID: pid}
}

func queryProcessInfoOpenProcess(pid uint32) (Info, bool) {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return Info{PID: pid}, false
	}
	defer syscall.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessName.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return Info{PID: pid}, false
	}
	fullPath := syscall.UTF16ToString(buf[:size])
	name := filepath.Base(fullPath)
	if name == "" || name == "." || name == string(filepath.Separator) {
		return Info{PID: pid}, false
	}
	return Info{
		PID:  pid,
		Name: name,
		Path: fullPath,
	}, true
}

// IsAdmin returns true if the current process runs with Administrator privileges.
func IsAdmin() bool {
	r1, _, _ := procIsUserAnAdmin.Call()
	return r1 != 0
}

// LookupTCPOwnerPID queries Windows GetExtendedTcpTable as a race-free fallback
// when a SYN packet reaches the network layer before the socket-layer event is cached.
func LookupTCPOwnerPID(isV6 bool, localIP netip.Addr, localPort uint16) (uint32, bool) {
	if isV6 {
		return lookupTCP6OwnerPID(localIP, localPort)
	}
	return lookupTCP4OwnerPID(localIP, localPort)
}

// LookupTCPListenerPIDs returns all PIDs currently listening (TCP LISTEN state) on the given local port
// across IPv4 and IPv6. Used to automatically bypass local upstream proxy processes and prevent loops.
func LookupTCPListenerPIDs(port uint16) []uint32 {
	if port == 0 {
		return nil
	}
	seen := make(map[uint32]struct{}, 2)
	var out []uint32
	add := func(pid uint32) {
		if pid <= 4 {
			return
		}
		if _, ok := seen[pid]; !ok {
			seen[pid] = struct{}{}
			out = append(out, pid)
		}
	}

	if buf, ok := getTCPTableBuffer(afInet); ok && len(buf) >= 4 {
		count := binary.LittleEndian.Uint32(buf[0:4])
		const rowSize = 24
		if int(4+count*rowSize) <= len(buf) {
			for i := uint32(0); i < count; i++ {
				off := 4 + i*rowSize
				state := binary.LittleEndian.Uint32(buf[off : off+4])
				if state != mibTCPStateListen {
					continue
				}
				rowPort := binary.BigEndian.Uint16(buf[off+8 : off+10])
				if rowPort != port {
					continue
				}
				pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
				add(pid)
			}
		}
	}

	if buf, ok := getTCPTableBuffer(afInet6); ok && len(buf) >= 4 {
		count := binary.LittleEndian.Uint32(buf[0:4])
		const rowSize = 56
		if int(4+count*rowSize) <= len(buf) {
			for i := uint32(0); i < count; i++ {
				off := 4 + i*rowSize
				state := binary.LittleEndian.Uint32(buf[off+48 : off+52])
				if state != mibTCPStateListen {
					continue
				}
				rowPort := binary.BigEndian.Uint16(buf[off+20 : off+22])
				if rowPort != port {
					continue
				}
				pid := binary.LittleEndian.Uint32(buf[off+52 : off+56])
				add(pid)
			}
		}
	}

	return out
}

func lookupTCP4OwnerPID(localIP netip.Addr, localPort uint16) (uint32, bool) {
	buf, ok := getTCPTableBuffer(afInet)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	const rowSize = 24 // MIB_TCPROW_OWNER_PID: 6 x uint32
	if int(4+count*rowSize) > len(buf) {
		return 0, false
	}
	target4 := localIP.As4()
	var fallbackPID uint32
	hasFallback := false

	for i := uint32(0); i < count; i++ {
		off := 4 + i*rowSize
		// Offsets: 0=dwState, 4=dwLocalAddr(network order), 8=dwLocalPort(network order in low 16 bits),
		// 12=dwRemoteAddr, 16=dwRemotePort, 20=dwOwningPid
		rowPort := binary.BigEndian.Uint16(buf[off+8 : off+10])
		if rowPort != localPort {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
		var rowIP [4]byte
		copy(rowIP[:], buf[off+4:off+8])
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

func lookupTCP6OwnerPID(localIP netip.Addr, localPort uint16) (uint32, bool) {
	buf, ok := getTCPTableBuffer(afInet6)
	if !ok || len(buf) < 4 {
		return 0, false
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	const rowSize = 56 // MIB_TCP6ROW_OWNER_PID: 16+4+4+16+4+4+4+4 = 56 bytes
	if int(4+count*rowSize) > len(buf) {
		return 0, false
	}
	target16 := localIP.As16()
	var zero16 [16]byte
	var fallbackPID uint32
	hasFallback := false

	for i := uint32(0); i < count; i++ {
		off := 4 + i*rowSize
		// Offsets: 0..15=ucLocalAddr, 16..19=dwLocalScopeId, 20..23=dwLocalPort(net order in low 16),
		// 24..39=ucRemoteAddr, 40..43=dwRemoteScopeId, 44..47=dwRemotePort, 48..51=dwState, 52..55=dwOwningPid
		rowPort := binary.BigEndian.Uint16(buf[off+20 : off+22])
		if rowPort != localPort {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+52 : off+56])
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

func getTCPTableBuffer(family uint32) ([]byte, bool) {
	var size uint32 = 32768
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r1, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
			uintptr(family),
			uintptr(tcpTableOwnerPIDAll),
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
