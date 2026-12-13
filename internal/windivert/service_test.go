package windivert

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type fakeSCMOps struct {
	openErr error
	svc     *fakeService
}

func (f *fakeSCMOps) OpenService(name string) (serviceHandle, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	return f.svc, nil
}

type fakeService struct {
	stopState     uint32
	stopErr       error
	queryStates   []uint32
	queryErr      error
	queryIdx      int
	deleteErr     error
	deleteCalled  bool
	closed        bool
}

func (s *fakeService) Stop() (uint32, error) {
	return s.stopState, s.stopErr
}

func (s *fakeService) QueryState() (uint32, error) {
	if s.queryErr != nil {
		return 0, s.queryErr
	}
	if len(s.queryStates) == 0 {
		return s.stopState, nil
	}
	idx := s.queryIdx
	if idx >= len(s.queryStates) {
		idx = len(s.queryStates) - 1
	}
	s.queryIdx++
	return s.queryStates[idx], nil
}

func (s *fakeService) Delete() error {
	s.deleteCalled = true
	return s.deleteErr
}

func (s *fakeService) Close() {
	s.closed = true
}

func TestUnloadDriverAccessDenied(t *testing.T) {
	ops := &fakeSCMOps{openErr: errAccessDenied}
	res, err := unloadDriverWithOps(ops, 50*time.Millisecond, 5*time.Millisecond)
	if err == nil {
		t.Fatal("expected error on access denied")
	}
	if res.Deleted || res.Stopped {
		t.Fatalf("expected neither stopped nor deleted, got %+v", res)
	}
}

func TestUnloadDriverNotRegisteredIsClean(t *testing.T) {
	ops := &fakeSCMOps{openErr: errServiceDoesNotExist}
	res, err := unloadDriverWithOps(ops, 50*time.Millisecond, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("unexpected error when service does not exist: %v", err)
	}
	if res.Existed || !res.Stopped || !res.Deleted {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestUnloadDriverTimeoutDoesNotDelete(t *testing.T) {
	svc := &fakeService{
		stopState:   3, // SERVICE_STOP_PENDING
		queryStates: []uint32{3, 3, 3},
	}
	res, err := unloadDriverWithOps(&fakeSCMOps{svc: svc}, 30*time.Millisecond, 5*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if svc.deleteCalled {
		t.Fatal("DeleteService must not be called after stop timeout")
	}
	if res.Stopped || res.Deleted {
		t.Fatalf("unexpected result on timeout: %+v", res)
	}
}

func TestUnloadDriverQueryErrorDoesNotDelete(t *testing.T) {
	svc := &fakeService{
		stopState: 3,
		queryErr:  syscall.Errno(5),
	}
	res, err := unloadDriverWithOps(&fakeSCMOps{svc: svc}, 30*time.Millisecond, 5*time.Millisecond)
	if err == nil {
		t.Fatal("expected query error")
	}
	if svc.deleteCalled {
		t.Fatal("DeleteService must not be called after QueryServiceStatus failure")
	}
	if res.Deleted {
		t.Fatalf("unexpected Deleted=true: %+v", res)
	}
}

func TestUnloadDriverDeleteFailureReported(t *testing.T) {
	svc := &fakeService{
		stopState: serviceStateStopped,
		deleteErr: errServiceMarkedForDel,
	}
	res, err := unloadDriverWithOps(&fakeSCMOps{svc: svc}, 30*time.Millisecond, 5*time.Millisecond)
	if err == nil {
		t.Fatal("expected error when service is marked for deletion")
	}
	if !res.Stopped || !res.MarkedForDelete || res.Deleted {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCheckDriverFilesRejectsMissingOrRelative(t *testing.T) {
	emptyDir := t.TempDir()
	if _, _, err := CheckDriverFiles(emptyDir); err == nil {
		t.Fatal("expected error for missing WinDivert files")
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "WinDivert.dll"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckDriverFiles(emptyDir); err == nil {
		t.Fatal("expected error when WinDivert64.sys is missing")
	}
	if err := Init("WinDivert.dll"); err == nil {
		t.Fatal("expected Init to reject bare relative DLL name")
	}
}
