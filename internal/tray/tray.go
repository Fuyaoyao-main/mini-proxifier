package tray

import (
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	wmClose           = 0x0010
	wmDestroy         = 0x0002
	wmCommand         = 0x0111
	wmSetIcon         = 0x0080
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmTrayCallback    = 0x8000 + 20 // WM_APP + 20 (avoiding go-webview2's WM_APP)

	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	iconSmall = 0
	iconBig   = 1

	swHide    = 0
	swRestore = 9
	swShow    = 5

	gwlpWndProc = -4

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton  = 0x0002
	tpmBottomAlign  = 0x0020
	tpmReturnCmd    = 0x0100
	tpmNonotify     = 0x0080

	cmdOpen   = 1001
	cmdToggle = 1002
	cmdQuit   = 1003
)

type point struct {
	X int32
	Y int32
}

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// notifyIconDataW matches Win32 NOTIFYICONDATAW (Vista+ V4).
type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         guid
	HBalloonIcon     uintptr
}

// Callbacks connects the native Windows tray & window subclass to the Go app.
type Callbacks struct {
	ShouldCloseToTray func() bool
	IsEngineRunning   func() bool
	OnToggleEngine    func()
	OnQuit            func()
}

// Controller owns the system tray icon and subclasses the main WebView2 HWND.
type Controller struct {
	hwnd       uintptr
	origProc   uintptr
	cb         Callbacks
	iconActive uintptr
	iconIdle   uintptr
	quitting   atomic.Bool
	mu         sync.Mutex
	trayAdded  bool
}

var (
	ctrlMu      sync.RWMutex
	ctrlByHWND  = map[uintptr]*Controller{}
	wndProcOnce sync.Once
	wndProcCB   uintptr
)

// Attach subclasses hwnd, sets the custom window icon, and registers the Windows system tray icon.
func Attach(hwnd uintptr, cb Callbacks) *Controller {
	c := &Controller{
		hwnd:       hwnd,
		cb:         cb,
		iconActive: CreateAppIcon(true),
		iconIdle:   CreateAppIcon(false),
	}

	ctrlMu.Lock()
	ctrlByHWND[hwnd] = c
	ctrlMu.Unlock()

	wndProcOnce.Do(func() {
		wndProcCB = syscall.NewCallback(subclassWndProc)
	})

	// Set window titlebar & taskbar icons.
	if c.iconActive != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, c.iconActive)
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, c.iconActive)
	}

	// Subclass HWND WndProc.
	idx := int32(gwlpWndProc)
	orig, _, _ := procSetWindowLongPtrW.Call(hwnd, uintptr(idx), wndProcCB)
	c.origProc = orig

	// Add system tray icon.
	c.addOrUpdateTray(false, "")
	return c
}

// UpdateState updates the tray icon & tooltip to reflect running/stopped status.
func (c *Controller) UpdateState(running bool) {
	c.UpdateStatus(running, "")
}

// UpdateStatus updates the tray icon & tooltip, surfacing fatal engine errors when present.
func (c *Controller) UpdateStatus(running bool, errMsg string) {
	if c == nil {
		return
	}
	c.addOrUpdateTray(running, errMsg)
}

func (c *Controller) addOrUpdateTray(running bool, errMsg string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	icon := c.iconIdle
	tip := "Mini-Proxifier - 已停止"
	if running {
		icon = c.iconActive
		tip = "Mini-Proxifier - 代理接管运行中"
	} else if errMsg != "" {
		tip = "Mini-Proxifier - 引擎异常停止（请打开查看原因）"
	}

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = c.hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayCallback
	nid.HIcon = icon
	copyUTF16(nid.SzTip[:], tip)

	msg := uint32(nimModify)
	if !c.trayAdded {
		msg = nimAdd
	}
	r1, _, _ := procShellNotifyIconW.Call(uintptr(msg), uintptr(unsafe.Pointer(&nid)))
	if r1 != 0 && !c.trayAdded {
		c.trayAdded = true
	}
}

// ShowWindow restores and brings the main window to the foreground.
func (c *Controller) ShowWindow() {
	if c == nil || c.hwnd == 0 {
		return
	}
	_, _, _ = procShowWindow.Call(c.hwnd, swRestore)
	_, _, _ = procShowWindow.Call(c.hwnd, swShow)
	_, _, _ = procSetForegroundWindow.Call(c.hwnd)
}

// HideWindow hides the main window into the system tray.
func (c *Controller) HideWindow() {
	if c == nil || c.hwnd == 0 {
		return
	}
	_, _, _ = procShowWindow.Call(c.hwnd, swHide)
}

// Cleanup removes the tray icon and frees created GDI icons.
func (c *Controller) Cleanup() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.trayAdded {
		var nid notifyIconDataW
		nid.CbSize = uint32(unsafe.Sizeof(nid))
		nid.HWnd = c.hwnd
		nid.UID = 1
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		c.trayAdded = false
	}
	c.mu.Unlock()

	DestroyIcon(c.iconActive)
	DestroyIcon(c.iconIdle)
	c.iconActive = 0
	c.iconIdle = 0
}

// ForceQuit marks quitting so WM_CLOSE proceeds and destroys the window.
func (c *Controller) ForceQuit() {
	if c == nil {
		return
	}
	c.quitting.Store(true)
	c.Cleanup()
	if c.hwnd != 0 {
		_, _, _ = procPostMessageW.Call(c.hwnd, wmClose, 0, 0)
	}
}

func (c *Controller) showContextMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendMenuItem(menu, mfString, cmdOpen, "打开 Mini-Proxifier 主界面")
	_, _, _ = procSetMenuDefaultItem.Call(menu, cmdOpen, 0)
	appendMenuItem(menu, mfSeparator, 0, "")

	running := c.cb.IsEngineRunning != nil && c.cb.IsEngineRunning()
	if running {
		appendMenuItem(menu, mfString, cmdToggle, "停止代理接管")
	} else {
		appendMenuItem(menu, mfString, cmdToggle, "启动代理接管")
	}
	appendMenuItem(menu, mfSeparator, 0, "")
	appendMenuItem(menu, mfString, cmdQuit, "退出 Mini-Proxifier")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(c.hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd|tpmNonotify,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		c.hwnd,
		0,
	)

	switch cmd {
	case cmdOpen:
		c.ShowWindow()
	case cmdToggle:
		if c.cb.OnToggleEngine != nil {
			go c.cb.OnToggleEngine()
		}
	case cmdQuit:
		c.quitting.Store(true)
		if c.cb.OnQuit != nil {
			c.cb.OnQuit()
		}
	}
}

func appendMenuItem(menu uintptr, flags uint32, id uintptr, text string) {
	if text != "" {
		if p, err := syscall.UTF16PtrFromString(text); err == nil {
			_, _, _ = procAppendMenuW.Call(menu, uintptr(flags), id, uintptr(unsafe.Pointer(p)))
			return
		}
	}
	_, _, _ = procAppendMenuW.Call(menu, uintptr(flags), id, 0)
}

func subclassWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	ctrlMu.RLock()
	c := ctrlByHWND[hwnd]
	ctrlMu.RUnlock()
	if c == nil {
		return 0
	}

	switch msg {
	case wmTrayCallback:
		switch uint32(lParam & 0xFFFF) {
		case wmLButtonUp, wmLButtonDblClk:
			c.ShowWindow()
			return 0
		case wmRButtonUp:
			c.showContextMenu()
			return 0
		}

	case wmClose:
		if !c.quitting.Load() && c.cb.ShouldCloseToTray != nil && c.cb.ShouldCloseToTray() {
			c.HideWindow()
			return 0
		}
		c.quitting.Store(true)
		c.Cleanup()
		if c.cb.OnQuit != nil {
			c.cb.OnQuit()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmQueryEndSession, wmEndSession:
		c.quitting.Store(true)
		c.Cleanup()
		if c.cb.OnQuit != nil {
			c.cb.OnQuit()
		}

	case wmDestroy:
		c.Cleanup()
		ctrlMu.Lock()
		delete(ctrlByHWND, hwnd)
		ctrlMu.Unlock()
	}

	ret, _, _ := procCallWindowProcW.Call(c.origProc, hwnd, msg, wParam, lParam)
	return ret
}

func copyUTF16(dst []uint16, s string) {
	u16, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u16)
	if n > len(dst) {
		n = len(dst)
		u16[n-1] = 0
	}
	copy(dst, u16[:n])
}
