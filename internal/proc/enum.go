package proc

import (
	"fmt"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	th32csSnapProcess = 0x00000002
	maxPath           = 260
)

var (
	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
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

// RelaunchAsAdmin triggers a UAC elevation prompt to launch exePath with Administrator privileges.
func RelaunchAsAdmin(exePath, args, workDir string) error {
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	var argsPtr *uint16
	if args != "" {
		argsPtr, err = syscall.UTF16PtrFromString(args)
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
