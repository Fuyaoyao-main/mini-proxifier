package proc

import (
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	systemProcessIDInformationClass = 88
	statusInfoLengthMismatch        = 0xC0000004
	maxNTImageNameBytes             = 65534
	dosDriveRefreshCooldown         = 30 * time.Second
)

var (
	ntdll                        = syscall.NewLazyDLL("ntdll.dll")
	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")

	procGetLogicalDriveStringsW = kernel32.NewProc("GetLogicalDriveStringsW")
	procQueryDosDeviceW         = kernel32.NewProc("QueryDosDeviceW")
)

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

type systemProcessIDInformation struct {
	ProcessID uintptr
	ImageName unicodeString
}

type ntDriveMapping struct {
	device string // e.g. \Device\HarddiskVolume3
	drive  string // e.g. C:
}

var (
	dosDriveMu          sync.RWMutex
	dosDriveMappings    []ntDriveMapping
	dosDriveLastRefresh time.Time
)

// queryProcessImagePathByNt resolves a process image path without requiring OpenProcess,
// allowing Mini-Proxifier to identify Protected Process Light (PPL) and hardened-DACL
// Windows services (e.g. MsMpEng.exe, MpDefenderCoreService.exe, lsass.exe, DiagTrack).
func queryProcessImagePathByNt(pid uint32) string {
	if pid == 0 {
		return ""
	}
	if err := procNtQuerySystemInformation.Find(); err != nil {
		return ""
	}

	ntPath := queryRawNTImagePath(pid)
	if ntPath == "" {
		return ""
	}
	return ntDevicePathToWin32(ntPath)
}

func queryRawNTImagePath(pid uint32) string {
	buf := make([]uint16, 512)
	for attempt := 0; attempt < 2; attempt++ {
		info := systemProcessIDInformation{
			ProcessID: uintptr(pid),
			ImageName: unicodeString{
				Length:        0,
				MaximumLength: uint16(len(buf) * 2),
				Buffer:        &buf[0],
			},
		}
		r1, _, _ := procNtQuerySystemInformation.Call(
			uintptr(systemProcessIDInformationClass),
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
			0,
		)
		runtime.KeepAlive(buf)
		status := uint32(r1)
		if status == 0 {
			wcharLen := int(info.ImageName.Length / 2)
			if wcharLen <= 0 {
				return ""
			}
			if wcharLen > len(buf) {
				wcharLen = len(buf)
			}
			return syscall.UTF16ToString(buf[:wcharLen])
		}
		if status == statusInfoLengthMismatch && info.ImageName.MaximumLength > 0 && attempt == 0 {
			wantBytes := int(info.ImageName.MaximumLength)
			if wantBytes > maxNTImageNameBytes {
				wantBytes = maxNTImageNameBytes
			}
			wantWchars := (wantBytes + 1) / 2
			if wantWchars <= len(buf) {
				wantWchars = len(buf) * 2
			}
			if wantWchars*2 > maxNTImageNameBytes {
				wantWchars = maxNTImageNameBytes / 2
			}
			buf = make([]uint16, wantWchars)
			continue
		}
		return ""
	}
	return ""
}

func ntDevicePathToWin32(ntPath string) string {
	if ntPath == "" {
		return ""
	}
	// UNC network redirector prefix: \Device\Mup\server\share -> \\server\share
	const mupPrefix = `\Device\Mup\`
	if len(ntPath) > len(mupPrefix) && strings.EqualFold(ntPath[:len(mupPrefix)], mupPrefix) {
		return `\\` + ntPath[len(mupPrefix):]
	}

	if converted, ok := translateWithCachedMappings(ntPath, false); ok {
		return converted
	}
	// Refresh drive table lazily (rate-limited) if an unmapped \Device\... volume appears.
	if strings.HasPrefix(strings.ToLower(ntPath), `\device\`) {
		if converted, ok := translateWithCachedMappings(ntPath, true); ok {
			return converted
		}
	}
	return ntPath
}

func translateWithCachedMappings(ntPath string, forceRefresh bool) (string, bool) {
	dosDriveMu.RLock()
	mappings := dosDriveMappings
	last := dosDriveLastRefresh
	dosDriveMu.RUnlock()

	if len(mappings) == 0 || (forceRefresh && time.Since(last) >= dosDriveRefreshCooldown) {
		fresh := loadDosDriveMappings()
		dosDriveMu.Lock()
		dosDriveMappings = fresh
		dosDriveLastRefresh = time.Now()
		mappings = fresh
		dosDriveMu.Unlock()
	}

	return applyDriveMappings(ntPath, mappings)
}

func applyDriveMappings(ntPath string, mappings []ntDriveMapping) (string, bool) {
	for _, m := range mappings {
		if len(ntPath) < len(m.device) {
			continue
		}
		if !strings.EqualFold(ntPath[:len(m.device)], m.device) {
			continue
		}
		if len(ntPath) == len(m.device) || ntPath[len(m.device)] == '\\' {
			return m.drive + ntPath[len(m.device):], true
		}
	}
	return "", false
}

func loadDosDriveMappings() []ntDriveMapping {
	buf := make([]uint16, 256)
	r1, _, _ := procGetLogicalDriveStringsW.Call(
		uintptr(len(buf)-1),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 == 0 || int(r1) >= len(buf) {
		return nil
	}

	var out []ntDriveMapping
	targetBuf := make([]uint16, 1024)
	start := 0
	limit := int(r1)
	for i := 0; i < limit; i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			rawDrive := syscall.UTF16ToString(buf[start:i])
			drive := strings.TrimRight(rawDrive, `\`)
			if len(drive) == 2 && drive[1] == ':' {
				if devPtr, err := syscall.UTF16PtrFromString(drive); err == nil {
					n, _, _ := procQueryDosDeviceW.Call(
						uintptr(unsafe.Pointer(devPtr)),
						uintptr(unsafe.Pointer(&targetBuf[0])),
						uintptr(len(targetBuf)),
					)
					if n > 0 {
						devPath := strings.TrimRight(syscall.UTF16ToString(targetBuf[:n]), `\`)
						if devPath != "" {
							out = append(out, ntDriveMapping{
								device: devPath,
								drive:  drive,
							})
						}
					}
				}
			}
		}
		start = i + 1
	}

	// Sort longest device prefix first so \Device\HarddiskVolume10 precedes \Device\HarddiskVolume1.
	sort.Slice(out, func(i, j int) bool {
		return len(out[i].device) > len(out[j].device)
	})
	return out
}
