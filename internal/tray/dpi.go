package tray

import (
	"syscall"
)

const (
	smCxScreen = 0
	smCyScreen = 1
)

var (
	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	procGetDpiForSystem               = user32.NewProc("GetDpiForSystem")
	procGetSystemMetrics              = user32.NewProc("GetSystemMetrics")

	shcore                     = syscall.NewLazyDLL("shcore.dll")
	procSetProcessDpiAwareness = shcore.NewProc("SetProcessDpiAwareness")
)

// EnableHighDPI activates Windows Per-Monitor V2 DPI awareness so WebView2 renders
// natively at physical screen resolution (e.g. 150%/200%) without blurry bitmap stretching.
// Returns the current system DPI (96 = 100%, 144 = 150%, 192 = 200%).
func EnableHighDPI() uint32 {
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
	const perMonitorV2 = ^uintptr(3)
	if procSetProcessDpiAwarenessContext.Find() == nil {
		if r1, _, _ := procSetProcessDpiAwarenessContext.Call(perMonitorV2); r1 != 0 {
			return SystemDPI()
		}
	}
	// Fallback for older Windows 8.1/10 builds: PROCESS_PER_MONITOR_DPI_AWARE == 2
	if procSetProcessDpiAwareness.Find() == nil {
		_, _, _ = procSetProcessDpiAwareness.Call(2)
		return SystemDPI()
	}
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
	return SystemDPI()
}

// SystemDPI returns the Windows system DPI (96 when unavailable).
func SystemDPI() uint32 {
	if procGetDpiForSystem.Find() == nil {
		if dpi, _, _ := procGetDpiForSystem.Call(); dpi >= 96 && dpi <= 480 {
			return uint32(dpi)
		}
	}
	return 96
}

// ScaleWindowSize converts logical CSS pixels (96-DPI basis) to crisp physical pixels
// for CreateWindowExW, clamped safely within the physical display bounds.
func ScaleWindowSize(logicalW, logicalH uint, dpi uint32) (uint, uint) {
	if dpi < 96 {
		dpi = 96
	}
	physW := uint(uint64(logicalW) * uint64(dpi) / 96)
	physH := uint(uint64(logicalH) * uint64(dpi) / 96)

	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	if scrW > 320 && scrH > 240 {
		maxW := uint(scrW) * 92 / 100
		maxH := uint(scrH) * 90 / 100
		if physW > maxW {
			physW = maxW
		}
		if physH > maxH {
			physH = maxH
		}
	}
	return physW, physH
}
