package windivert

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const (
	scManagerConnect    = 0x0001
	serviceQueryStatus  = 0x0004
	serviceStop         = 0x0020
	serviceDelete       = 0x00010000
	serviceControlStop  = 0x00000001
	serviceStateStopped = 0x00000001

	errServiceDoesNotExist = 1060
	errServiceNotActive    = 1062
)

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

var (
	advapi32               = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerW     = advapi32.NewProc("OpenSCManagerW")
	procOpenServiceW       = advapi32.NewProc("OpenServiceW")
	procControlService     = advapi32.NewProc("ControlService")
	procQueryServiceStatus = advapi32.NewProc("QueryServiceStatus")
	procDeleteService      = advapi32.NewProc("DeleteService")
	procCloseServiceHandle = advapi32.NewProc("CloseServiceHandle")
)

// UnloadDriver cleanly stops and unregisters the WinDivert kernel driver service
// after all WinDivert handles have been closed, releasing the kernel lock on WinDivert64.sys.
// If another application still holds an open WinDivert handle, Windows rejects the stop
// cleanly and this function returns an error without disturbing the other process.
func UnloadDriver() error {
	scm, _, err := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return fmt.Errorf("OpenSCManagerW failed: %w", err)
	}
	defer procCloseServiceHandle.Call(scm)

	svcName, err := syscall.UTF16PtrFromString("WinDivert")
	if err != nil {
		return err
	}
	svc, _, openErr := procOpenServiceW.Call(
		scm,
		uintptr(unsafe.Pointer(svcName)),
		serviceStop|serviceDelete|serviceQueryStatus,
	)
	if svc == 0 {
		if errno, ok := openErr.(syscall.Errno); ok && errno == errServiceDoesNotExist {
			return nil
		}
		return fmt.Errorf("OpenServiceW(WinDivert) failed: %w", openErr)
	}
	defer procCloseServiceHandle.Call(svc)

	var st serviceStatus
	r1, _, stopErr := procControlService.Call(svc, serviceControlStop, uintptr(unsafe.Pointer(&st)))
	if r1 == 0 {
		if errno, ok := stopErr.(syscall.Errno); !ok || errno != errServiceNotActive {
			return fmt.Errorf("ControlService(STOP) failed (another handle may still be open): %w", stopErr)
		}
	} else {
		// Wait briefly for the kernel driver to reach SERVICE_STOPPED so WinDivert64.sys is unlocked.
		deadline := time.Now().Add(2 * time.Second)
		for st.CurrentState != serviceStateStopped && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
			q1, _, _ := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st)))
			if q1 == 0 {
				break
			}
		}
	}

	_, _, _ = procDeleteService.Call(svc)
	return nil
}
