package sysproxy

import (
	"fmt"
	"log"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	hkeyCurrentUser     = uintptr(0x80000001)
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	keyQueryValue = 0x0001
	keySetValue   = 0x0002
	keyNotify     = 0x0010

	regSZ    = 1
	regDWORD = 4

	regNotifyChangeLastSet = 0x00000004

	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39

	waitObject0  = 0x00000000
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

	kernel32                   = syscall.NewLazyDLL("kernel32.dll")
	procCreateEventW           = kernel32.NewProc("CreateEventW")
	procSetEvent               = kernel32.NewProc("SetEvent")
	procWaitForMultipleObjects = kernel32.NewProc("WaitForMultipleObjects")
	procCloseHandle            = kernel32.NewProc("CloseHandle")
)

// State describes the current Windows WinINet (HKCU) manual system proxy settings.
type State struct {
	Enabled       bool   `json:"enabled"`
	Server        string `json:"server,omitempty"`
	AutoConfigURL string `json:"auto_config_url,omitempty"`
}

// StopResult describes the outcome of stopping the guard and restoring ProxyEnable.
type StopResult struct {
	WatcherStopped   bool   `json:"watcher_stopped"`
	RestoreAttempted bool   `json:"restore_attempted"`
	Restored         bool   `json:"restored"`
	Conflict         bool   `json:"conflict"`
	ConflictDetail   string `json:"conflict_detail,omitempty"`
	Error            string `json:"error,omitempty"`
}

// Query reads the current Windows HKCU manual system proxy settings without modifying them.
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

// registryOps abstracts HKCU Internet Settings access and async notification for fault-injection tests.
type registryOps interface {
	Query() (State, error)
	SetEnabled(enabled bool) error
	OpenNotify() (notifySession, error)
}

type notifySession interface {
	Arm() error
	Wait() (triggered bool, stopped bool, err error)
	SignalStop()
	Close()
}

type winRegistryOps struct{}

func (winRegistryOps) Query() (State, error)    { return Query() }
func (winRegistryOps) SetEnabled(en bool) error { return SetEnabled(en) }
func (winRegistryOps) OpenNotify() (notifySession, error) {
	hKey, err := openInternetSettings(keyQueryValue | keyNotify)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("CreateEventW failed")
	}
	return &winNotifySession{
		hKey:      hKey,
		notifyEvt: notifyEvt,
		stopEvt:   stopEvt,
	}, nil
}

type winNotifySession struct {
	hKey      uintptr
	notifyEvt uintptr
	stopEvt   uintptr
	closeOnce sync.Once
}

func (s *winNotifySession) Arm() error {
	r1, _, _ := procRegNotifyChangeKeyVal.Call(
		s.hKey,
		0, // bWatchSubtree = FALSE
		regNotifyChangeLastSet,
		s.notifyEvt,
		1, // fAsynchronous = TRUE (bound to calling OS thread)
	)
	if r1 != 0 {
		return fmt.Errorf("RegNotifyChangeKeyValue failed: error %d", r1)
	}
	return nil
}

func (s *winNotifySession) Wait() (bool, bool, error) {
	handles := [2]uintptr{s.notifyEvt, s.stopEvt}
	waitRes, _, callErr := procWaitForMultipleObjects.Call(
		2,
		uintptr(unsafe.Pointer(&handles[0])),
		0, // bWaitAll = FALSE
		waitInfinite,
	)
	switch waitRes {
	case waitObject0:
		return true, false, nil
	case waitObject0 + 1:
		return false, true, nil
	default:
		return false, false, fmt.Errorf("WaitForMultipleObjects failed (res=0x%x): %w", waitRes, callErr)
	}
}

func (s *winNotifySession) SignalStop() {
	if s.stopEvt != 0 {
		_, _, _ = procSetEvent.Call(s.stopEvt)
	}
}

func (s *winNotifySession) Close() {
	s.closeOnce.Do(func() {
		if s.hKey != 0 {
			_, _, _ = procRegCloseKey.Call(s.hKey)
			s.hKey = 0
		}
		if s.notifyEvt != 0 {
			_, _, _ = procCloseHandle.Call(s.notifyEvt)
			s.notifyEvt = 0
		}
		if s.stopEvt != 0 {
			_, _, _ = procCloseHandle.Call(s.stopEvt)
			s.stopEvt = 0
		}
	})
}

type watcherRun struct {
	sess   notifySession
	doneCh chan struct{}
	dead   bool
	errMsg string
}

type restoreOutcome struct {
	restored       bool
	conflict       bool
	conflictDetail string
	err            error
}

// Guard keeps Windows HKCU manual proxy switch (ProxyEnable) disabled while active
// using zero-polling RegNotifyChangeKeyValue notifications.
// Restore responsibility is tracked independently from watcher liveness so watcher
// failures never silently drop restoration of the user's original ProxyEnable setting.
type Guard struct {
	ops             registryOps
	debounce        time.Duration
	stopTimeout     time.Duration
	ctrlMu          sync.Mutex // serializes Start and Stop
	mu              sync.Mutex
	watcherAlive    bool
	modifiedByUs    bool
	origServer      string
	restoreOnStop   bool
	sessionEnded    bool
	lastError       string
	lastConflict    string
	activeRun       *watcherRun
	session         notifySession
	doneCh          chan struct{}
	onChange        func()
	suppressedCount atomic.Int64
}

func NewGuard(onChange func()) *Guard {
	return newGuardWithOps(winRegistryOps{}, onChange, 80*time.Millisecond, 2*time.Second)
}

func newGuardWithOps(ops registryOps, onChange func(), debounce, stopTimeout time.Duration) *Guard {
	return &Guard{
		ops:         ops,
		debounce:    debounce,
		stopTimeout: stopTimeout,
		onChange:    onChange,
	}
}

func (g *Guard) IsActive() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.watcherAlive
}

func (g *Guard) LastError() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastError
}

func (g *Guard) LastConflict() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastConflict
}

func (g *Guard) HasPendingRestore() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.modifiedByUs
}

func (g *Guard) SuppressedCount() int64 {
	return g.suppressedCount.Load()
}

// SetRestoreOnStop updates whether Stop should restore a previously enabled manual proxy switch.
func (g *Guard) SetRestoreOnStop(restore bool) {
	g.mu.Lock()
	g.restoreOnStop = restore
	g.mu.Unlock()
}

// Start prepares and arms the registry notification watcher BEFORE modifying ProxyEnable.
// If any preparation step fails or the watcher exits before startup commits, Windows settings
// are left untouched (or safely rolled back) and an error is returned.
func (g *Guard) Start(restoreOnStop bool) error {
	g.ctrlMu.Lock()
	err, notify := g.startLocked(restoreOnStop)
	g.ctrlMu.Unlock()
	if notify && g.onChange != nil {
		g.onChange()
	}
	return err
}

func (g *Guard) startLocked(restoreOnStop bool) (error, bool) {
	g.mu.Lock()
	if g.watcherAlive {
		g.restoreOnStop = restoreOnStop
		g.mu.Unlock()
		return nil, false
	}
	if g.sessionEnded {
		g.modifiedByUs = false
		g.origServer = ""
		g.sessionEnded = false
	}
	g.restoreOnStop = restoreOnStop
	g.lastError = ""
	g.lastConflict = ""
	g.mu.Unlock()

	st, err := g.ops.Query()
	if err != nil {
		g.recordError(err.Error())
		return err, true
	}

	sess, err := g.ops.OpenNotify()
	if err != nil {
		g.recordError(err.Error())
		return err, true
	}

	armCh := make(chan error, 1)
	run := &watcherRun{
		sess:   sess,
		doneCh: make(chan struct{}),
	}
	go g.watchLoop(run, armCh)

	// Wait until RegNotifyChangeKeyValue succeeds on the locked watcher thread BEFORE mutating registry.
	if armErr := <-armCh; armErr != nil {
		<-run.doneCh
		g.recordError(armErr.Error())
		return armErr, true
	}

	// Verify watcher has not already exited before mutating registry.
	g.mu.Lock()
	earlyDead, earlyMsg := run.dead, run.errMsg
	g.mu.Unlock()
	if earlyDead {
		<-run.doneCh
		if earlyMsg == "" {
			earlyMsg = "registry watcher terminated before startup committed"
		}
		g.recordError(earlyMsg)
		return fmt.Errorf("system proxy registry watcher exited during startup: %s", earlyMsg), true
	}

	// Watcher is armed and live; now disable ProxyEnable if currently enabled.
	modifiedNow := false
	if st.Enabled {
		if err := g.ops.SetEnabled(false); err != nil {
			sess.SignalStop()
			select {
			case <-run.doneCh:
			case <-time.After(g.stopTimeout):
			}
			g.recordError(err.Error())
			return err, true
		}
		modifiedNow = true
	}

	// Commit active state atomically ONLY if the watcher is still alive.
	g.mu.Lock()
	if run.dead {
		deadMsg := run.errMsg
		if deadMsg == "" {
			deadMsg = "registry watcher terminated before startup committed"
		}
		g.watcherAlive = false
		g.activeRun = nil
		g.session = nil
		g.doneCh = nil
		g.lastError = deadMsg
		g.mu.Unlock()

		select {
		case <-run.doneCh:
		case <-time.After(g.stopTimeout):
		}

		if modifiedNow {
			out := g.safeRestoreProxyEnable(st.Server, true)
			if out.err != nil {
				g.mu.Lock()
				g.modifiedByUs = true
				g.origServer = st.Server
				g.lastError = joinErr(deadMsg, fmt.Sprintf("rollback failed: %v", out.err))
				g.mu.Unlock()
				return fmt.Errorf("system proxy registry watcher exited during startup (%s); rollback failed: %w", deadMsg, out.err), true
			}
			if out.conflict {
				return fmt.Errorf("system proxy registry watcher exited during startup (%s); %s", deadMsg, out.conflictDetail), true
			}
		}
		return fmt.Errorf("system proxy registry watcher exited during startup: %s", deadMsg), true
	}

	g.watcherAlive = true
	g.activeRun = run
	g.session = sess
	g.doneCh = run.doneCh
	g.restoreOnStop = restoreOnStop
	if modifiedNow {
		g.modifiedByUs = true
		g.origServer = st.Server
	}
	g.mu.Unlock()

	if modifiedNow {
		log.Printf("[READY] System proxy guard active: disabled Windows manual ProxyEnable (was %s)", st.Server)
	} else {
		log.Printf("[READY] System proxy guard active: watching HKCU Internet Settings (ProxyEnable currently off)")
	}
	return nil, true
}

func (g *Guard) recordError(msg string) {
	g.mu.Lock()
	g.lastError = msg
	g.mu.Unlock()
}

func (g *Guard) setError(msg string) {
	g.recordError(msg)
	if g.onChange != nil {
		g.onChange()
	}
}

// safeRestoreProxyEnable verifies the current Windows proxy state before re-enabling
// ProxyEnable so neither stopLocked nor startLocked rollback ever blindly enables a
// different or cleared ProxyServer owned by another application.
func (g *Guard) safeRestoreProxyEnable(origServer string, rollback bool) restoreOutcome {
	action := "restore"
	if rollback {
		action = "rollback"
	}

	cur, qErr := g.ops.Query()
	if qErr != nil {
		return restoreOutcome{
			err: fmt.Errorf("failed to verify current Windows proxy state before %s: %w", action, qErr),
		}
	}

	if cur.Enabled {
		// Already enabled externally; do not overwrite.
		out := restoreOutcome{restored: true}
		if cur.Server != origServer {
			out.conflict = true
			if cur.Server == "" {
				out.conflictDetail = fmt.Sprintf("Windows ProxyServer was cleared externally (was %q)", origServer)
			} else {
				out.conflictDetail = fmt.Sprintf("Windows ProxyServer changed externally from %q to %q", origServer, cur.Server)
			}
		}
		g.mu.Lock()
		if out.conflict {
			g.lastConflict = out.conflictDetail
		}
		g.modifiedByUs = false
		g.origServer = ""
		g.mu.Unlock()
		return out
	}

	if cur.Server != origServer {
		// Concurrent external client changed or cleared ProxyServer; do not blindly enable it.
		var detail string
		if cur.Server == "" {
			detail = fmt.Sprintf("Skipped auto-%s of ProxyEnable because ProxyServer was cleared externally (was %q)", action, origServer)
		} else {
			detail = fmt.Sprintf("Skipped auto-%s of ProxyEnable because ProxyServer changed externally from %q to %q", action, origServer, cur.Server)
		}
		log.Printf("[WARN]  %s", detail)
		g.mu.Lock()
		g.lastConflict = detail
		g.modifiedByUs = false
		g.origServer = ""
		g.mu.Unlock()
		return restoreOutcome{
			restored:       false,
			conflict:       true,
			conflictDetail: detail,
		}
	}

	if err := g.ops.SetEnabled(true); err != nil {
		return restoreOutcome{
			err: fmt.Errorf("failed to %s Windows ProxyEnable: %w", action, err),
		}
	}

	g.mu.Lock()
	g.modifiedByUs = false
	g.origServer = ""
	g.mu.Unlock()
	if rollback {
		log.Printf("[WARN]  Rolled back Windows manual ProxyEnable state (enabled) after watcher startup exit")
	} else {
		log.Printf("[STOP]  Restored previous Windows manual ProxyEnable state (enabled)")
	}
	return restoreOutcome{restored: true}
}

func (g *Guard) watchLoop(run *watcherRun, initialArmCh chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		g.mu.Lock()
		run.dead = true
		if g.activeRun == run {
			g.watcherAlive = false
			g.activeRun = nil
			g.session = nil
			g.doneCh = nil
		}
		g.mu.Unlock()
		run.sess.Close()
		close(run.doneCh)
	}()

	if err := run.sess.Arm(); err != nil {
		initialArmCh <- err
		return
	}
	initialArmCh <- nil

	for {
		triggered, stopped, err := run.sess.Wait()
		if stopped {
			return
		}
		if err != nil || !triggered {
			msg := "registry watcher terminated unexpectedly"
			if err != nil {
				msg = err.Error()
			}
			log.Printf("[WARN]  System proxy registry watcher stopped: %s", msg)
			g.markWatcherDead(run, msg)
			return
		}

		if g.debounce > 0 {
			time.Sleep(g.debounce)
		}

		// Re-arm BEFORE checking/suppressing so changes during suppression are not missed.
		if err := run.sess.Arm(); err != nil {
			log.Printf("[WARN]  System proxy registry watcher re-arm failed: %v", err)
			g.markWatcherDead(run, err.Error())
			return
		}

		st, qErr := g.ops.Query()
		if qErr == nil && st.Enabled {
			if err := g.ops.SetEnabled(false); err != nil {
				log.Printf("[WARN]  Failed to suppress external system proxy enable: %v", err)
				g.setError(err.Error())
			} else {
				n := g.suppressedCount.Add(1)
				log.Printf("[WARN]  Suppressed external re-enable of Windows manual proxy (%s) [count=%d]", st.Server, n)
				if g.onChange != nil {
					g.onChange()
				}
			}
		}
	}
}

func (g *Guard) markWatcherDead(run *watcherRun, errMsg string) {
	notify := false
	g.mu.Lock()
	run.dead = true
	run.errMsg = errMsg
	if g.activeRun == run {
		g.watcherAlive = false
		g.activeRun = nil
		g.session = nil
		g.doneCh = nil
		g.lastError = errMsg
		notify = true
	}
	g.mu.Unlock()
	if notify && g.onChange != nil {
		g.onChange()
	}
}

// Stop stops the registry watcher (if alive) and independently handles restoration
// of ProxyEnable if this guard previously disabled it.
func (g *Guard) Stop() StopResult {
	g.ctrlMu.Lock()
	res := g.stopLocked()
	g.ctrlMu.Unlock()
	if g.onChange != nil {
		g.onChange()
	}
	return res
}

func (g *Guard) stopLocked() StopResult {
	g.mu.Lock()
	sess := g.session
	doneCh := g.doneCh
	hadWatcher := g.watcherAlive || sess != nil
	shouldRestore := g.restoreOnStop && g.modifiedByUs
	origServer := g.origServer
	if !g.restoreOnStop {
		g.modifiedByUs = false
		g.origServer = ""
	}
	g.watcherAlive = false
	g.activeRun = nil
	g.session = nil
	g.doneCh = nil
	g.sessionEnded = true
	g.mu.Unlock()

	res := StopResult{WatcherStopped: true}

	if hadWatcher {
		if sess != nil {
			sess.SignalStop()
		}
		if doneCh != nil {
			select {
			case <-doneCh:
				res.WatcherStopped = true
			case <-time.After(g.stopTimeout):
				res.WatcherStopped = false
				res.Error = "timed out waiting for system proxy registry watcher to stop"
				log.Printf("[WARN]  %s", res.Error)
			}
		}
	}

	if shouldRestore {
		res.RestoreAttempted = true
		out := g.safeRestoreProxyEnable(origServer, false)
		res.Restored = out.restored
		res.Conflict = out.conflict
		res.ConflictDetail = out.conflictDetail
		if out.err != nil {
			res.Error = joinErr(res.Error, out.err.Error())
			log.Printf("[WARN]  %s", out.err.Error())
			g.recordError(res.Error)
		}
	}

	return res
}

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "; " + b
}
