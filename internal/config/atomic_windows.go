//go:build windows

package config

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	replaceFileWriteThrough = 0x00000001
	moveFileReplaceExisting = 0x00000001
	moveFileWriteThrough    = 0x00000008
)

var (
	kernel32Atomic   = syscall.NewLazyDLL("kernel32.dll")
	procReplaceFileW = kernel32Atomic.NewProc("ReplaceFileW")
	procMoveFileExW  = kernel32Atomic.NewProc("MoveFileExW")
)

// atomicReplaceFile safely replaces dst with tmp on Windows without truncating or overwriting
// dst in place on failure. When dst already exists, ReplaceFileW is used; when dst does not
// exist yet, MoveFileExW with MOVEFILE_WRITE_THROUGH is used.
func atomicReplaceFile(tmpPath, dstPath string) error {
	tmpPtr, err := syscall.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	dstPtr, err := syscall.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}

	if _, statErr := os.Stat(dstPath); statErr == nil {
		r1, _, callErr := procReplaceFileW.Call(
			uintptr(unsafe.Pointer(dstPtr)),
			uintptr(unsafe.Pointer(tmpPtr)),
			0,
			replaceFileWriteThrough,
			0,
			0,
		)
		if r1 == 0 {
			return fmt.Errorf("ReplaceFileW(%q <- %q): %w", dstPath, tmpPath, callErr)
		}
		return nil
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("stat %q: %w", dstPath, statErr)
	}

	r1, _, callErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(tmpPtr)),
		uintptr(unsafe.Pointer(dstPtr)),
		moveFileReplaceExisting|moveFileWriteThrough,
	)
	if r1 == 0 {
		return fmt.Errorf("MoveFileExW(%q -> %q): %w", tmpPath, dstPath, callErr)
	}
	return nil
}
