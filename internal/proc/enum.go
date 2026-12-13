package proc

import (
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	th32csSnapProcess = 0x00000002
	maxPath           = 260

	eventModifyState = 0x0002
	waitObject0      = 0x00000000
	waitTimeout      = 0x00000102
)

var (
	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
	procCreateEventW             = kernel32.NewProc("CreateEventW")
	procOpenEventW               = kernel32.NewProc("OpenEventW")
	procSetEvent                 = kernel32.NewProc("SetEvent")
	procWaitForSingleObject      = kernel32.NewProc("WaitForSingleObject")
	procShellExecuteW            = shell32.NewProc("ShellExecuteW")
)

type processEntry32W struct {
	Size            uint32
	CntUsage        uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	CntThreads      uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [maxPath]uint16
}

// RunningProcess summarizes a unique running executable for the GUI process picker.
type RunningProcess struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Count int    `json:"count"`
	PID   uint32 `json:"pid"`
}

// ListRunningProcesses returns a deduplicated, alphabetically sorted list of running Windows processes.
func ListRunningProcesses() ([]RunningProcess, error) {
	snap, _, err := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == ^uintptr(0) {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot failed: %w", err)
	}
	defer syscall.CloseHandle(syscall.Handle(snap))

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))

	r1, _, err := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	if r1 == 0 {
		return nil, fmt.Errorf("Process32FirstW failed: %w", err)
	}

	byName := make(map[string]*RunningProcess, 128)
	for {
		name := syscall.UTF16ToString(entry.ExeFile[:])
		if name != "" && !strings.EqualFold(name, "[System Process]") && !strings.EqualFold(name, "System") {
			key := strings.ToLower(name)
			rp, exists := byName[key]
			if !exists {
				info := queryProcessInfo(entry.ProcessID)
				rp = &RunningProcess{
					Name:  name,
					Path:  info.Path,
					Count: 1,
					PID:   entry.ProcessID,
				}
				byName[key] = rp
			} else {
				rp.Count++
				if rp.Path == "" {
					info := queryProcessInfo(entry.ProcessID)
					if info.Path != "" {
						rp.Path = info.Path
					}
				}
			}
		}

		r1, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
		if r1 == 0 {
			break
		}
	}

	result := make([]RunningProcess, 0, len(byName))
	for _, rp := range byName {
		result = append(result, *rp)
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i].Name) < strings.ToLower(result[j].Name)
	})
	return result, nil
}

// FormatWindowsArgs safely escapes command-line arguments containing spaces or quotes for ShellExecuteW.
func FormatWindowsArgs(args []string) string {
	escaped := make([]string, 0, len(args))
	for _, a := range args {
		escaped = append(escaped, syscall.EscapeArg(a))
	}
	return strings.Join(escaped, " ")
}

// RelaunchAsAdmin triggers a UAC elevation prompt to launch exePath with Administrator privileges
// and properly quoted command-line arguments (preserving custom config paths with spaces).
func RelaunchAsAdmin(exePath string, args []string, workDir string) error {
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	joinedArgs := FormatWindowsArgs(args)
	var argsPtr *uint16
	if joinedArgs != "" {
		argsPtr, err = syscall.UTF16PtrFromString(joinedArgs)
		if err != nil {
			return err
		}
	}
	var dirPtr *uint16
	if workDir != "" {
		dirPtr, err = syscall.UTF16PtrFromString(workDir)
		if err != nil {
			return err
		}
	}

	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		1, // SW_SHOWNORMAL
	)
	if r1 <= 32 {
		return fmt.Errorf("ShellExecuteW runas failed (code=%d): %w", r1, callErr)
	}
	return nil
}

// CreateHandoffEvent creates a manual-reset named Win32 event so a newly launched elevated instance
// can confirm it loaded the expected configuration before the previous instance exits.
func CreateHandoffEvent(name string) (syscall.Handle, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, _, callErr := procCreateEventW.Call(0, 1, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return 0, fmt.Errorf("CreateEventW(%q) failed: %w", name, callErr)
	}
	return syscall.Handle(h), nil
}

// WaitForHandoffEvent waits up to timeout for the handoff event to be signaled.
func WaitForHandoffEvent(h syscall.Handle, timeout time.Duration) (bool, error) {
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1
	}
	res, _, callErr := procWaitForSingleObject.Call(uintptr(h), uintptr(ms))
	switch res {
	case waitObject0:
		return true, nil
	case waitTimeout:
		return false, nil
	default:
		return false, fmt.Errorf("WaitForSingleObject failed (res=0x%x): %w", res, callErr)
	}
}

// SignalHandoffEvent signals a named handoff event created by the previous process instance.
func SignalHandoffEvent(name string) error {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, _, callErr := procOpenEventW.Call(eventModifyState, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		return fmt.Errorf("OpenEventW(%q) failed: %w", name, callErr)
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	r1, _, setErr := procSetEvent.Call(h)
	if r1 == 0 {
		return fmt.Errorf("SetEvent(%q) failed: %w", name, setErr)
	}
	return nil
}
