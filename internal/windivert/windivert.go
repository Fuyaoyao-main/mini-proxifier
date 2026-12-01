package windivert

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

// WinDivert 2.2 constants matching include/windivert.h.
type Layer uint32

const (
	LayerNetwork        Layer = 0
	LayerNetworkForward Layer = 1
	LayerFlow           Layer = 2
	LayerSocket         Layer = 3
	LayerReflect        Layer = 4
)

type Event uint8

const (
	EventNetworkPacket   Event = 0
	EventFlowEstablished Event = 1
	EventFlowDeleted     Event = 2
	EventSocketBind      Event = 3
	EventSocketConnect   Event = 4
	EventSocketListen    Event = 5
	EventSocketAccept    Event = 6
	EventSocketClose     Event = 7
	EventReflectOpen     Event = 8
	EventReflectClose    Event = 9
)

const (
	FlagSniff     uint64 = 0x0001
	FlagDrop      uint64 = 0x0002
	FlagRecvOnly  uint64 = 0x0004
	FlagSendOnly  uint64 = 0x0008
	FlagNoInstall uint64 = 0x0010
	FlagFragments uint64 = 0x0020
)

type Param uint32

const (
	ParamQueueLength  Param = 0
	ParamQueueTime    Param = 1
	ParamQueueSize    Param = 2
	ParamVersionMajor Param = 3
	ParamVersionMinor Param = 4
)

type ShutdownHow uint32

const (
	ShutdownRecv ShutdownHow = 0x1
	ShutdownSend ShutdownHow = 0x2
	ShutdownBoth ShutdownHow = 0x3
)

const (
	MTUMax = 40 + 0xFFFF
)

// Address matches WINDIVERT_ADDRESS from WinDivert 2.2 windivert.h (exact size: 80 bytes).
type Address struct {
	Timestamp int64
	Flags     uint32 // Layer:8 | Event:8 | Sniffed:1 | Outbound:1 | Loopback:1 | Impostor:1 | IPv6:1 | IPChecksum:1 | TCPChecksum:1 | UDPChecksum:1 | Reserved1:8
	Reserved2 uint32
	Data      [64]byte
}

// NetworkData matches WINDIVERT_DATA_NETWORK inside Address.Data.
type NetworkData struct {
	IfIdx    uint32
	SubIfIdx uint32
}

// SocketData matches WINDIVERT_DATA_SOCKET inside Address.Data.
type SocketData struct {
	EndpointID       uint64
	ParentEndpointID uint64
	ProcessID        uint32
	LocalAddr        [4]uint32
	RemoteAddr       [4]uint32
	LocalPort        uint16
	RemotePort       uint16
	Protocol         uint8
}

func (a *Address) Layer() Layer   { return Layer(a.Flags & 0xFF) }
func (a *Address) Event() Event   { return Event((a.Flags >> 8) & 0xFF) }
func (a *Address) Sniffed() bool  { return (a.Flags & (1 << 16)) != 0 }
func (a *Address) Outbound() bool { return (a.Flags & (1 << 17)) != 0 }
func (a *Address) Loopback() bool { return (a.Flags & (1 << 18)) != 0 }
func (a *Address) Impostor() bool { return (a.Flags & (1 << 19)) != 0 }
func (a *Address) IPv6() bool     { return (a.Flags & (1 << 20)) != 0 }

func (a *Address) SetOutbound(v bool) {
	if v {
		a.Flags |= (1 << 17)
	} else {
		a.Flags &^= (1 << 17)
	}
}

func (a *Address) SetImpostor(v bool) {
	if v {
		a.Flags |= (1 << 19)
	} else {
		a.Flags &^= (1 << 19)
	}
}

func (a *Address) SetLoopback(v bool) {
	if v {
		a.Flags |= (1 << 18)
	} else {
		a.Flags &^= (1 << 18)
	}
}

func (a *Address) Network() NetworkData {
	return NetworkData{
		IfIdx:    binary.LittleEndian.Uint32(a.Data[0:4]),
		SubIfIdx: binary.LittleEndian.Uint32(a.Data[4:8]),
	}
}

func (a *Address) Socket() SocketData {
	var s SocketData
	s.EndpointID = binary.LittleEndian.Uint64(a.Data[0:8])
	s.ParentEndpointID = binary.LittleEndian.Uint64(a.Data[8:16])
	s.ProcessID = binary.LittleEndian.Uint32(a.Data[16:20])
	for i := 0; i < 4; i++ {
		s.LocalAddr[i] = binary.LittleEndian.Uint32(a.Data[20+i*4 : 24+i*4])
		s.RemoteAddr[i] = binary.LittleEndian.Uint32(a.Data[36+i*4 : 40+i*4])
	}
	s.LocalPort = binary.LittleEndian.Uint16(a.Data[52:54])
	s.RemotePort = binary.LittleEndian.Uint16(a.Data[54:56])
	s.Protocol = a.Data[56]
	return s
}

// LocalIP converts WinDivert socket host-order address array into netip.Addr.
func (a *Address) SocketLocalIP() netip.Addr {
	s := a.Socket()
	return decodeWinDivertAddr(s.LocalAddr, a.IPv6())
}

// RemoteIP converts WinDivert socket host-order address array into netip.Addr.
func (a *Address) SocketRemoteIP() netip.Addr {
	s := a.Socket()
	return decodeWinDivertAddr(s.RemoteAddr, a.IPv6())
}

// In WinDivert 2.2, SOCKET/FLOW addresses are stored in host byte order:
//   - IPv4: words[0] is IPv4 uint32 in host byte order (e.g. 0x7f000001 for 127.0.0.1).
//   - IPv6: words[3] is the most-significant 32-bit word, words[0] is least-significant,
//     matching WinDivertHelperHtonIPv6Address (which reverses word order and byte-swaps each word).
func decodeWinDivertAddr(words [4]uint32, isV6 bool) netip.Addr {
	if !isV6 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], words[0])
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint32(b[0:4], words[3])
	binary.BigEndian.PutUint32(b[4:8], words[2])
	binary.BigEndian.PutUint32(b[8:12], words[1])
	binary.BigEndian.PutUint32(b[12:16], words[0])
	return netip.AddrFrom16(b)
}

var (
	dllOnce sync.Once
	dllErr  error

	procOpen          *syscall.LazyProc
	procRecv          *syscall.LazyProc
	procSend          *syscall.LazyProc
	procShutdown      *syscall.LazyProc
	procClose         *syscall.LazyProc
	procSetParam      *syscall.LazyProc
	procCalcChecksums *syscall.LazyProc
)

// Init loads WinDivert.dll from the executable directory (or working directory / PATH).
func Init(dllPath string) error {
	dllOnce.Do(func() {
		resolved := dllPath
		if resolved == "" {
			if exe, err := os.Executable(); err == nil {
				cand := filepath.Join(filepath.Dir(exe), "WinDivert.dll")
				if _, err := os.Stat(cand); err == nil {
					resolved = cand
				}
			}
			if resolved == "" {
				resolved = "WinDivert.dll"
			}
		}

		dll := syscall.NewLazyDLL(resolved)
		if err := dll.Load(); err != nil {
			dllErr = fmt.Errorf("load WinDivert.dll (%q): %w (ensure WinDivert.dll and WinDivert64.sys are placed beside mini-proxifier.exe)", resolved, err)
			return
		}
		procOpen = dll.NewProc("WinDivertOpen")
		procRecv = dll.NewProc("WinDivertRecv")
		procSend = dll.NewProc("WinDivertSend")
		procShutdown = dll.NewProc("WinDivertShutdown")
		procClose = dll.NewProc("WinDivertClose")
		procSetParam = dll.NewProc("WinDivertSetParam")
		procCalcChecksums = dll.NewProc("WinDivertHelperCalcChecksums")
	})
	return dllErr
}

type Handle struct {
	h syscall.Handle
}

func Open(filter string, layer Layer, priority int16, flags uint64) (*Handle, error) {
	if err := Init(""); err != nil {
		return nil, err
	}
	fBytes, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	r1, _, lastErr := procOpen.Call(
		uintptr(unsafe.Pointer(fBytes)),
		uintptr(layer),
		uintptr(uint16(priority)),
		uintptr(flags),
	)
	if syscall.Handle(r1) == syscall.InvalidHandle {
		return nil, fmt.Errorf("WinDivertOpen(%q, layer=%d): %w", filter, layer, lastErr)
	}
	return &Handle{h: syscall.Handle(r1)}, nil
}

func (h *Handle) SetParam(param Param, value uint64) error {
	r1, _, lastErr := procSetParam.Call(uintptr(h.h), uintptr(param), uintptr(value))
	if r1 == 0 {
		return fmt.Errorf("WinDivertSetParam(%d=%d): %w", param, value, lastErr)
	}
	return nil
}

func (h *Handle) Recv(buf []byte, addr *Address) (int, error) {
	var recvLen uint32
	var bufPtr uintptr
	if len(buf) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&buf[0]))
	}
	r1, _, lastErr := procRecv.Call(
		uintptr(h.h),
		bufPtr,
		uintptr(uint32(len(buf))),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(recvLen), nil
}

func (h *Handle) Send(pkt []byte, addr *Address) (int, error) {
	var sendLen uint32
	r1, _, lastErr := procSend.Call(
		uintptr(h.h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(uint32(len(pkt))),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(sendLen), nil
}

func (h *Handle) Shutdown(how ShutdownHow) error {
	r1, _, lastErr := procShutdown.Call(uintptr(h.h), uintptr(how))
	if r1 == 0 {
		return lastErr
	}
	return nil
}

func (h *Handle) Close() error {
	if h == nil || h.h == 0 || h.h == syscall.InvalidHandle {
		return nil
	}
	r1, _, lastErr := procClose.Call(uintptr(h.h))
	h.h = syscall.InvalidHandle
	if r1 == 0 {
		return lastErr
	}
	return nil
}

// CalcChecksums calls WinDivertHelperCalcChecksums to update IPv4/TCP/UDP checksums in place.
func CalcChecksums(pkt []byte, addr *Address, flags uint64) bool {
	r1, _, _ := procCalcChecksums.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(uint32(len(pkt))),
		uintptr(unsafe.Pointer(addr)),
		uintptr(flags),
	)
	return r1 != 0
}
