package console

import (
	"fmt"
	"log"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	stdInputHandle      = ^uintptr(10 - 1) // STD_INPUT_HANDLE = (DWORD)-10
	enableQuickEditMode = 0x0040
	enableExtendedFlags = 0x0080
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetStdHandle       = kernel32.NewProc("GetStdHandle")
	procGetConsoleMode     = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode     = kernel32.NewProc("SetConsoleMode")
	procSetConsoleCtrlHdlr = kernel32.NewProc("SetConsoleCtrlHandler")
)

// DisableQuickEdit disables Windows Console QuickEdit mode so clicking inside cmd.exe
// never freezes console output or steals Ctrl+C.
func DisableQuickEdit() bool {
	h, _, _ := procGetStdHandle.Call(stdInputHandle)
	if h == 0 || h == ^uintptr(0) {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return false
	}
	newMode := (mode &^ enableQuickEditMode) | enableExtendedFlags
	r2, _, _ := procSetConsoleMode.Call(h, uintptr(newMode))
	return r2 != 0
}

// RegisterCloseHandler catches CTRL_C_EVENT (0), CTRL_BREAK_EVENT (1), and CTRL_CLOSE_EVENT (2)
// so clicking the window X button cleanly shuts down WinDivert handles before Windows terminates the process.
func RegisterCloseHandler(onShutdown func()) {
	var once sync.Once
	cb := syscall.NewCallback(func(ctrlType uint32) uintptr {
		// 0=CTRL_C, 1=CTRL_BREAK, 2=CTRL_CLOSE, 5=CTRL_LOGOFF, 6=CTRL_SHUTDOWN
		once.Do(func() {
			onShutdown()
			// Give shutdown goroutine enough time to close WinDivert handles and unload driver on CTRL_CLOSE.
			if ctrlType == 2 {
				time.Sleep(1200 * time.Millisecond)
			}
		})
		return 1
	})
	_, _, _ = procSetConsoleCtrlHdlr.Call(cb, 1)
}

type asyncLogWriter struct {
	ch chan string
}

func (w *asyncLogWriter) Write(p []byte) (int, error) {
	msg := string(p)
	select {
	case w.ch <- msg:
	default:
		// Never block the packet/network loop even if stdout or disk stalls.
	}
	return len(p), nil
}

// SetupAsyncLogger configures non-blocking logging to both console and a persistent log file.
func SetupAsyncLogger(logPath string) (closeFn func()) {
	var file *os.File
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			file = f
			_, _ = fmt.Fprintf(file, "\n===== mini-proxifier session started %s =====\n", time.Now().Format(time.RFC3339))
		}
	}

	ch := make(chan string, 2048)
	done := make(chan struct{})

	go func() {
		defer close(done)
		for msg := range ch {
			_, _ = os.Stdout.WriteString(msg)
			if file != nil {
				_, _ = file.WriteString(msg)
			}
		}
		if file != nil {
			_ = file.Sync()
			_ = file.Close()
		}
	}()

	log.SetOutput(&asyncLogWriter{ch: ch})
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	var once sync.Once
	return func() {
		once.Do(func() {
			close(ch)
			select {
			case <-done:
			case <-time.After(1 * time.Second):
			}
		})
	}
}
