package windivert

import (
	"errors"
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

	errAccessDenied         syscall.Errno = 5
	errServiceDoesNotExist  syscall.Errno = 1060
	errServiceNotActive     syscall.Errno = 1062
	errServiceMarkedForDel  syscall.Errno = 1072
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

// UnloadResult provides step-by-step confirmation of WinDivert service stop & unregister.
type UnloadResult struct {
	Existed         bool   `json:"existed"`
	StopRequested   bool   `json:"stop_requested"`
	Stopped         bool   `json:"stopped"`
	DeleteRequested bool   `json:"delete_requested"`
	Deleted         bool   `json:"deleted"`
	MarkedForDelete bool   `json:"marked_for_delete"`
	CurrentState    uint32 `json:"current_state"`
	Message         string `json:"message"`
	Error           string `json:"error,omitempty"`
}

type scmOps interface {
	OpenService(name string) (serviceHandle, error)
}

type serviceHandle interface {
	Stop() (uint32, error)
	QueryState() (uint32, error)
	Delete() error
	Close()
}

type winSCMOps struct{}

type winServiceHandle struct {
	scm uintptr
	svc uintptr
}

func (winSCMOps) OpenService(name string) (serviceHandle, error) {
	scm, _, err := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return nil, fmt.Errorf("OpenSCManagerW failed: %w", err)
	}
	svcName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		_, _, _ = procCloseServiceHandle.Call(scm)
		return nil, err
	}
	svc, _, openErr := procOpenServiceW.Call(
		scm,
		uintptr(unsafe.Pointer(svcName)),
		serviceStop|serviceDelete|serviceQueryStatus,
	)
	if svc == 0 {
		_, _, _ = procCloseServiceHandle.Call(scm)
		return nil, openErr
	}
	return &winServiceHandle{scm: scm, svc: svc}, nil
}

func (h *winServiceHandle) Stop() (uint32, error) {
	var st serviceStatus
	r1, _, stopErr := procControlService.Call(h.svc, serviceControlStop, uintptr(unsafe.Pointer(&st)))
	if r1 == 0 {
		return st.CurrentState, stopErr
	}
	return st.CurrentState, nil
}

func (h *winServiceHandle) QueryState() (uint32, error) {
	var st serviceStatus
	r1, _, queryErr := procQueryServiceStatus.Call(h.svc, uintptr(unsafe.Pointer(&st)))
	if r1 == 0 {
		return 0, queryErr
	}
	return st.CurrentState, nil
}

func (h *winServiceHandle) Delete() error {
	r1, _, delErr := procDeleteService.Call(h.svc)
	if r1 == 0 {
		return delErr
	}
	return nil
}

func (h *winServiceHandle) Close() {
	if h.svc != 0 {
		_, _, _ = procCloseServiceHandle.Call(h.svc)
		h.svc = 0
	}
	if h.scm != 0 {
		_, _, _ = procCloseServiceHandle.Call(h.scm)
		h.scm = 0
	}
}

// UnloadDriver stops and unregisters the WinDivert kernel driver service,
// returning an error if any step fails or times out.
func UnloadDriver() error {
	_, err := UnloadDriverDetailed()
	return err
}

// UnloadDriverDetailed executes stop -> verified wait -> delete on the WinDivert SCM service,
// never calling DeleteService after a failed/timed-out stop and never swallowing DeleteService errors.
func UnloadDriverDetailed() (UnloadResult, error) {
	return unloadDriverWithOps(winSCMOps{}, 3*time.Second, 50*time.Millisecond)
}

func unloadDriverWithOps(ops scmOps, waitTimeout, pollInterval time.Duration) (UnloadResult, error) {
	var res UnloadResult
	svc, err := ops.OpenService("WinDivert")
	if err != nil {
		if errors.Is(err, errServiceDoesNotExist) {
			res.Existed = false
			res.Stopped = true
			res.Deleted = true
			res.Message = "WinDivert service is not registered."
			return res, nil
		}
		res.Error = fmt.Sprintf("OpenServiceW(WinDivert) failed: %v", err)
		res.Message = res.Error
		return res, fmt.Errorf("%s", res.Error)
	}
	defer svc.Close()
	res.Existed = true

	res.StopRequested = true
	state, stopErr := svc.Stop()
	res.CurrentState = state
	if stopErr != nil {
		if errors.Is(stopErr, errServiceNotActive) {
			res.Stopped = true
			res.CurrentState = serviceStateStopped
		} else {
			res.Error = fmt.Sprintf("ControlService(STOP) failed (another process may still hold a WinDivert handle): %v", stopErr)
			res.Message = res.Error
			return res, fmt.Errorf("%s", res.Error)
		}
	} else {
		deadline := time.Now().Add(waitTimeout)
		for state != serviceStateStopped && time.Now().Before(deadline) {
			time.Sleep(pollInterval)
			qState, qErr := svc.QueryState()
			if qErr != nil {
				res.Error = fmt.Sprintf("QueryServiceStatus failed while waiting for WinDivert to stop: %v", qErr)
				res.Message = res.Error
				return res, fmt.Errorf("%s", res.Error)
			}
			state = qState
			res.CurrentState = state
		}
		if state != serviceStateStopped {
			res.Error = fmt.Sprintf("timed out waiting for WinDivert service to reach SERVICE_STOPPED (state=%d)", state)
			res.Message = res.Error
			return res, fmt.Errorf("%s", res.Error)
		}
		res.Stopped = true
	}

	res.DeleteRequested = true
	if delErr := svc.Delete(); delErr != nil {
		if errors.Is(delErr, errServiceMarkedForDel) {
			res.MarkedForDelete = true
			res.Error = "WinDivert service is marked for deletion (still held open by another handle/process)"
			res.Message = res.Error
			return res, fmt.Errorf("%s", res.Error)
		}
		res.Error = fmt.Sprintf("DeleteService(WinDivert) failed: %v", delErr)
		res.Message = res.Error
		return res, fmt.Errorf("%s", res.Error)
	}
	res.Deleted = true
	res.Message = "WinDivert kernel driver stopped and unregistered cleanly."
	return res, nil
}
