package tray

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"syscall"
	"unsafe"
)

var (
	user32                  = syscall.NewLazyDLL("user32.dll")
	procCreateIconFromResEx = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon         = user32.NewProc("DestroyIcon")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procSetWindowLongPtrW   = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW     = user32.NewProc("CallWindowProcW")
	procSetMenuDefaultItem  = user32.NewProc("SetMenuDefaultItem")
	procDestroyWindow       = user32.NewProc("DestroyWindow")

	shell32              = syscall.NewLazyDLL("shell32.dll")
	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
)

// CreateAppIcon builds a crisp high-DPI 64x64 Windows HICON in memory:
// cobalt-blue rounded tile with a clean geometric dual-route chevron mark.
func CreateAppIcon(active bool) uintptr {
	const size = 64
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	bgTop := color.NRGBA{R: 29, G: 94, B: 255, A: 255}
	bgBot := color.NRGBA{R: 17, G: 66, B: 206, A: 255}
	if !active {
		bgTop = color.NRGBA{R: 71, G: 85, B: 105, A: 255}
		bgBot = color.NRGBA{R: 51, G: 65, B: 85, A: 255}
	}

	const radius = 14.0
	for y := 0; y < size; y++ {
		t := float64(y) / float64(size-1)
		cr := uint8(float64(bgTop.R)*(1-t) + float64(bgBot.R)*t)
		cg := uint8(float64(bgTop.G)*(1-t) + float64(bgBot.G)*t)
		cb := uint8(float64(bgTop.B)*(1-t) + float64(bgBot.B)*t)

		for x := 0; x < size; x++ {
			alpha := roundedRectCoverage(float64(x)+0.5, float64(y)+0.5, 2, 2, size-4, size-4, radius)
			if alpha <= 0 {
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{R: cr, G: cg, B: cb, A: uint8(alpha * 255)})
		}
	}

	white := color.NRGBA{R: 255, G: 255, B: 255, A: 255}
	// Upper route arrow (left -> right)
	drawThickSegment(img, 14, 24, 44, 24, 4.4, white)
	drawThickSegment(img, 36, 16, 46, 24, 4.4, white)
	drawThickSegment(img, 36, 32, 46, 24, 4.4, white)
	// Lower return arrow (right -> left)
	softBlue := color.NRGBA{R: 219, G: 234, B: 254, A: 255}
	drawThickSegment(img, 20, 42, 50, 42, 4.4, softBlue)
	drawThickSegment(img, 28, 34, 18, 42, 4.4, softBlue)
	drawThickSegment(img, 28, 50, 18, 42, 4.4, softBlue)

	// Emerald live indicator dot at bottom-right when active
	if active {
		drawCircle(img, 51, 51, 7.2, color.NRGBA{R: 16, G: 185, B: 129, A: 255})
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return 0
	}
	pngBytes := buf.Bytes()
	hIcon, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&pngBytes[0])),
		uintptr(len(pngBytes)),
		1,          // TRUE = icon
		0x00030000, // Windows Vista+ PNG icon format
		size,
		size,
		0,
	)
	return hIcon
}

func DestroyIcon(hIcon uintptr) {
	if hIcon != 0 {
		_, _, _ = procDestroyIcon.Call(hIcon)
	}
}

func roundedRectCoverage(px, py, rx, ry, rw, rh, r float64) float64 {
	cx := math.Max(rx+r, math.Min(px, rx+rw-r))
	cy := math.Max(ry+r, math.Min(py, ry+rh-r))
	dx := px - cx
	dy := py - cy
	dist := math.Hypot(dx, dy) - r
	if dist <= -0.5 {
		return 1
	}
	if dist >= 0.5 {
		return 0
	}
	return 0.5 - dist
}

func drawThickSegment(img *image.NRGBA, x1, y1, x2, y2, width float64, c color.NRGBA) {
	half := width / 2.0
	b := img.Bounds()
	vx := x2 - x1
	vy := y2 - y1
	l2 := vx*vx + vy*vy
	if l2 == 0 {
		return
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			px := float64(x) + 0.5
			py := float64(y) + 0.5
			t := ((px-x1)*vx + (py-y1)*vy) / l2
			if t < 0 {
				t = 0
			} else if t > 1 {
				t = 1
			}
			projX := x1 + t*vx
			projY := y1 + t*vy
			d := math.Hypot(px-projX, py-projY)
			if d < half+0.6 {
				cov := math.Max(0, math.Min(1, half+0.5-d))
				blendPixel(img, x, y, c, cov)
			}
		}
	}
}

func drawCircle(img *image.NRGBA, cx, cy, r float64, c color.NRGBA) {
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			d := math.Hypot(float64(x)+0.5-cx, float64(y)+0.5-cy)
			if d < r+0.6 {
				cov := math.Max(0, math.Min(1, r+0.5-d))
				blendPixel(img, x, y, c, cov)
			}
		}
	}
}

func blendPixel(img *image.NRGBA, x, y int, src color.NRGBA, cov float64) {
	a := (float64(src.A) / 255.0) * cov
	if a <= 0 {
		return
	}
	dst := img.NRGBAAt(x, y)
	da := float64(dst.A) / 255.0
	outA := a + da*(1-a)
	if outA <= 0 {
		return
	}
	outR := (float64(src.R)*a + float64(dst.R)*da*(1-a)) / outA
	outG := (float64(src.G)*a + float64(dst.G)*da*(1-a)) / outA
	outB := (float64(src.B)*a + float64(dst.B)*da*(1-a)) / outA
	img.SetNRGBA(x, y, color.NRGBA{
		R: uint8(math.Round(outR)),
		G: uint8(math.Round(outG)),
		B: uint8(math.Round(outB)),
		A: uint8(math.Round(outA * 255)),
	})
}
