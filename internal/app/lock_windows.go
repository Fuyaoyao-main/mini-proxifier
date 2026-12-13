//go:build windows

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	waitObject0   = 0x00000000
	waitAbandoned = 0x00000080
	waitTimeout   = 0x00000102

	configMutexWaitTimeoutMs = 10000
)

var (
	kernel32CfgLock         = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW        = kernel32CfgLock.NewProc("CreateMutexW")
	procWaitForSingleObject = kernel32CfgLock.NewProc("WaitForSingleObject")
	procReleaseMutex        = kernel32CfgLock.NewProc("ReleaseMutex")
	procCloseMutexHandle    = kernel32CfgLock.NewProc("CloseHandle")

	inProcPathLocks sync.Map // map[string]*sync.Mutex
)

func canonicalConfigLockKey(absPath string) string {
	cleaned := strings.ToLower(filepath.Clean(absPath))
	sum := sha256.Sum256([]byte(cleaned))
	return hex.EncodeToString(sum[:16])
}

func getInProcPathMutex(key string) *sync.Mutex {
	if existing, ok := inProcPathLocks.Load(key); ok {
		return existing.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := inProcPathLocks.LoadOrStore(key, mu)
	return actual.(*sync.Mutex)
}

// acquireConfigPathLock serializes config read-verify-save operations across both multiple
// in-process Manager instances and separate OS processes targeting the same config file,
// without creating stray .lock files in the config directory.
func acquireConfigPathLock(absPath string) (func(), error) {
	key := canonicalConfigLockKey(absPath)
	localMu := getInProcPathMutex(key)
	localMu.Lock()

	// Pin goroutine to a single OS thread for the lifetime of the Windows named mutex
	// because Win32 mutex ownership has strict OS-thread affinity.
	runtime.LockOSThread()

	mutexName := `Local\MiniProxifier-CfgLock-` + key
	namePtr, err := syscall.UTF16PtrFromString(mutexName)
	if err != nil {
		runtime.UnlockOSThread()
		localMu.Unlock()
		return nil, fmt.Errorf("encode config mutex name: %w", err)
	}

	hMutex, _, createErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if hMutex == 0 {
		runtime.UnlockOSThread()
		localMu.Unlock()
		return nil, fmt.Errorf("CreateMutexW(%s): %w", mutexName, createErr)
	}

	waitRes, _, waitErr := procWaitForSingleObject.Call(hMutex, configMutexWaitTimeoutMs)
	if waitRes != waitObject0 && waitRes != waitAbandoned {
		_, _, _ = procCloseMutexHandle.Call(hMutex)
		runtime.UnlockOSThread()
		localMu.Unlock()
		if waitRes == waitTimeout {
			return nil, fmt.Errorf("timed out waiting for config lock on %q", absPath)
		}
		return nil, fmt.Errorf("WaitForSingleObject(%s) failed (0x%x): %w", mutexName, waitRes, waitErr)
	}

	var once sync.Once
	unlock := func() {
		once.Do(func() {
			_, _, _ = procReleaseMutex.Call(hMutex)
			_, _, _ = procCloseMutexHandle.Call(hMutex)
			runtime.UnlockOSThread()
			localMu.Unlock()
		})
	}
	return unlock, nil
}
