package sysproxy

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	hkeyCurrentUser = uintptr(0x80000001)
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	keyQueryValue = 0x0001
	keySetValue   = 0x0002
	keyNotify     = 0x0010

	regSZ    = 1
	regDWORD = 4

	regNotifyChangeLastSet = 0x00000004

	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39

	waitObject0 = 0x00000000
	waitInfinite = 0xFFFFFFFF
)

var (
	advapi32                  = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW         = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW      = advapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW        = advapi32.NewProc("RegSetValueExW")
	procRegNotifyChangeKeyVal = advapi32.NewProc("RegNotifyChangeKeyValue")
	procRegCloseKey           = advapi32.NewProc("RegCloseKey")

	wininet                = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = wininet.NewProc("InternetSetOptionW")

	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procCreateEventW            = kernel32.NewProc("CreateEventW")
	procSetEvent                = kernel32.NewProc("SetEvent")
	procWaitForMultipleObjects  = kernel32.NewProc("WaitForMultipleObjects")
	procCloseHandle             = kernel32.NewProc("CloseHandle")
)

// State describes the current Windows WinINet (HKCU) system proxy settings.
type State struct {
	Enabled       bool   `json:"enabled"`
	Server        string `json:"server,omitempty"`
	AutoConfigURL string `json:"auto_config_url,omitempty"`
}

// Query reads the current Windows HKCU system proxy settings without modifying them.
func Query() (State, error) {
	hKey, err := openInternetSettings(keyQueryValue)
	if err != nil {
		return State{}, err
	}
	defer procRegCloseKey.Call(hKey)

	enabledVal, _ := queryDWORD(hKey, "ProxyEnable")
	server, _ := queryString(hKey, "ProxyServer")
	pac, _ := queryString(hKey, "AutoConfigURL")
	return State{
		Enabled:       enabledVal != 0,
		Server:        server,
		AutoConfigURL: pac,
	}, nil
}

// SetEnabled sets HKCU ProxyEnable to 1 (true) or 0 (false) and notifies WinINet/browsers immediately.
func SetEnabled(enabled bool) error {
	hKey, err := openInternetSettings(keyQueryValue | keySetValue)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(hKey)

	var val uint32
	if enabled {
		val = 1
	}
	namePtr, err := syscall.UTF16PtrFromString("ProxyEnable")
	if err != nil {
		return err
	}
	r1, _, _ := procRegSetValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		regDWORD,
		uintptr(unsafe.Pointer(&val)),
		4,
	)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(ProxyEnable) failed: error %d", r1)
	}
	notifyWinINet()
	return nil
}

func notifyWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func openInternetSettings(access uint32) (uintptr, error) {
	subKey, err := syscall.UTF16PtrFromString(internetSettingsKey)
	if err != nil {
		return 0, err
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKey)),
		0,
		uintptr(access),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("RegOpenKeyExW(Internet Settings) failed: error %d", r1)
	}
	return hKey, nil
}

func queryDWORD(hKey uintptr, name string) (uint32, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var valType uint32
	var val uint32
	size := uint32(4)
	r1, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("RegQueryValueExW(%s) error %d", name, r1)
	}
	if valType != regDWORD {
		return 0, fmt.Errorf("RegQueryValueExW(%s) unexpected type %d", name, valType)
	}
	return val, nil
}

func queryString(hKey uintptr, name string) (string, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	var valType uint32
	var size uint32
	r1, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != 0 || size == 0 {
		return "", fmt.Errorf("RegQueryValueExW(%s) error %d", name, r1)
	}
	buf := make([]uint16, (size+1)/2)
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != 0 {
		return "", fmt.Errorf("RegQueryValueExW(%s) read error %d", name, r1)
	}
	if valType != regSZ {
		return "", nil
	}
	return syscall.UTF16ToString(buf), nil
}

// Guard keeps Windows system proxy disabled while active using zero-polling
// Win32 RegNotifyChangeKeyValue notifications, and optionally restores the
// prior state when stopped.
type Guard struct {
	mu              sync.Mutex
	active          bool
	wasEnabled      bool
	restoreOnStop   bool
	stopEvent       uintptr
	doneCh          chan struct{}
	onChange        func()
	suppressedCount atomic.Int64
}

func NewGuard(onChange func()) *Guard {
	return &Guard{onChange: onChange}
}

func (g *Guard) IsActive() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

func (g *Guard) SuppressedCount() int64 {
	return g.suppressedCount.Load()
}

// SetRestoreOnStop updates whether Stop should restore a previously enabled system proxy.
func (g *Guard) SetRestoreOnStop(restore bool) {
	g.mu.Lock()
	g.restoreOnStop = restore
	g.mu.Unlock()
}

// Start snapshots the current system proxy state, disables it if enabled,
// and spawns the event-driven registry watcher.
func (g *Guard) Start(restoreOnStop bool) error {
	g.mu.Lock()
	if g.active {
		g.restoreOnStop = restoreOnStop
		g.mu.Unlock()
		return nil
	}

	st, err := Query()
	if err != nil {
		g.mu.Unlock()
		return err
	}
	g.wasEnabled = st.Enabled
	g.restoreOnStop = restoreOnStop

	if st.Enabled {
		if err := SetEnabled(false); err != nil {
			g.mu.Unlock()
			return err
		}
		log.Printf("[READY] System proxy takeover active: disabled Windows system proxy (was %s)", st.Server)
	} else {
		log.Printf("[READY] System proxy takeover active: watching HKCU Internet Settings (currently direct)")
	}

	hKey, err := openInternetSettings(keyQueryValue | keyNotify)
	if err != nil {
		g.mu.Unlock()
		return err
	}
	stopEvt, _, _ := procCreateEventW.Call(0, 1, 0, 0)
	notifyEvt, _, _ := procCreateEventW.Call(0, 0, 0, 0)
	if stopEvt == 0 || notifyEvt == 0 {
		if stopEvt != 0 {
			_, _, _ = procCloseHandle.Call(stopEvt)
		}
		if notifyEvt != 0 {
			_, _, _ = procCloseHandle.Call(notifyEvt)
		}
		_, _, _ = procRegCloseKey.Call(hKey)
		g.mu.Unlock()
		return fmt.Errorf("CreateEventW failed")
	}

	doneCh := make(chan struct{})
	g.active = true
	g.stopEvent = stopEvt
	g.doneCh = doneCh
	g.mu.Unlock()

	if g.onChange != nil {
		g.onChange()
	}

	go g.watchLoop(hKey, notifyEvt, stopEvt, doneCh)
	return nil
}

func (g *Guard) watchLoop(hKey, notifyEvt, stopEvt uintptr, doneCh chan struct{}) {
	defer func() {
		_, _, _ = procRegCloseKey.Call(hKey)
		_, _, _ = procCloseHandle.Call(notifyEvt)
		_, _, _ = procCloseHandle.Call(stopEvt)
		close(doneCh)
	}()

	handles := [2]uintptr{notifyEvt, stopEvt}
	for {
		r1, _, _ := procRegNotifyChangeKeyVal.Call(
			hKey,
			0, // bWatchSubtree = FALSE
			regNotifyChangeLastSet,
			notifyEvt,
			1, // fAsynchronous = TRUE
		)
		if r1 != 0 {
			log.Printf("[WARN]  System proxy registry watcher stopped (code=%d)", r1)
			return
		}

		waitRes, _, _ := procWaitForMultipleObjects.Call(
			2,
			uintptr(unsafe.Pointer(&handles[0])),
			0, // bWaitAll = FALSE
			waitInfinite,
		)
		if waitRes == waitObject0+1 {
			// stopEvt signaled.
			return
		}
		if waitRes != waitObject0 {
			return
		}

		// Brief debounce so external proxy clients finish writing both ProxyServer & ProxyEnable.
		time.Sleep(80 * time.Millisecond)

		st, err := Query()
		if err == nil && st.Enabled {
			if err := SetEnabled(false); err != nil {
				log.Printf("[WARN]  Failed to suppress external system proxy enable: %v", err)
			} else {
				n := g.suppressedCount.Add(1)
				log.Printf("[WARN]  Suppressed external re-enable of Windows system proxy (%s) [count=%d]", st.Server, n)
				if g.onChange != nil {
					g.onChange()
				}
			}
		}
	}
}

// Stop cancels the registry watcher and restores the prior Windows system proxy state if configured.
func (g *Guard) Stop() {
	g.mu.Lock()
	if !g.active {
		g.mu.Unlock()
		return
	}
	stopEvt := g.stopEvent
	doneCh := g.doneCh
	shouldRestore := g.restoreOnStop && g.wasEnabled
	g.active = false
	g.stopEvent = 0
	g.doneCh = nil
	g.mu.Unlock()

	if stopEvt != 0 {
		_, _, _ = procSetEvent.Call(stopEvt)
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(1500 * time.Millisecond):
		}
	}

	if shouldRestore {
		if err := SetEnabled(true); err != nil {
			log.Printf("[WARN]  Failed to restore previous Windows system proxy: %v", err)
		} else {
			log.Printf("[STOP]  Restored previous Windows system proxy state (enabled)")
		}
	}
	if g.onChange != nil {
		g.onChange()
	}
}
