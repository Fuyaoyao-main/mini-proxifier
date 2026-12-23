package console

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	stdInputHandle      = ^uintptr(10 - 1) // STD_INPUT_HANDLE = (DWORD)-10
	enableQuickEditMode = 0x0040
	enableExtendedFlags = 0x0080

	defaultMaxLogBytes int64 = 5 * 1024 * 1024 // 5 MB rotation threshold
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
			// Give shutdown goroutine enough time to close WinDivert handles on CTRL_CLOSE.
			if ctrlType == 2 {
				time.Sleep(1200 * time.Millisecond)
			}
		})
		return 1
	})
	_, _, _ = procSetConsoleCtrlHdlr.Call(cb, 1)
}

type logItem struct {
	seq       uint64
	raw       string
	disk      string
	writeDisk bool
}

// SafeAsyncLogger provides a close-safe, non-blocking, size-rotating async logger
// that never panics when late goroutines log during shutdown and defaults to not
// persisting per-connection destination hostnames to disk unless explicitly enabled.
type SafeAsyncLogger struct {
	logPath  string
	maxBytes int64
	sink     io.Writer
	ch       chan logItem
	done     chan struct{}

	sendMu    sync.RWMutex
	closed    bool
	closeOnce sync.Once

	fileMu      sync.Mutex
	file        *os.File
	writtenSize int64

	persistDetails    atomic.Bool
	diagnosticUntilMs atomic.Int64
	processed         atomic.Int64

	seq          atomic.Uint64
	diskDropUpTo atomic.Uint64
	sinkDropUpTo atomic.Uint64
}

func NewSafeAsyncLogger(logPath string, sink io.Writer, maxBytes int64) *SafeAsyncLogger {
	if maxBytes <= 0 {
		maxBytes = defaultMaxLogBytes
	}
	l := &SafeAsyncLogger{
		logPath:  logPath,
		maxBytes: maxBytes,
		sink:     sink,
		ch:       make(chan logItem, 2048),
		done:     make(chan struct{}),
	}
	if logPath != "" {
		l.openFileLocked()
	}
	go l.loop()
	return l
}

func (l *SafeAsyncLogger) openFileLocked() {
	if l.logPath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(l.logPath), 0o755)
	f, err := os.OpenFile(l.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	l.file = f
	if fi, err := f.Stat(); err == nil {
		l.writtenSize = fi.Size()
	}
}

func (l *SafeAsyncLogger) SetPersistConnectionDetails(persist bool, diagnosticUntilMs int64) {
	l.persistDetails.Store(persist)
	l.diagnosticUntilMs.Store(diagnosticUntilMs)
}

func (l *SafeAsyncLogger) persistDetailsEnabled() bool {
	if l.persistDetails.Load() {
		return true
	}
	until := l.diagnosticUntilMs.Load()
	return until > 0 && time.Now().UnixMilli() < until
}

// formatForDisk enforces default disk log privacy: per-connection traffic records are omitted
// and per-connection error/warning lines have their target hostnames/IPs redacted while
// preserving diagnostic error reasons (timeout, EOF, proxy status, policy) unless persistDetails
// or timed diagnostic logging is active.
func (l *SafeAsyncLogger) formatForDisk(msg string) (string, bool) {
	if l.persistDetailsEnabled() {
		return msg, true
	}
	isDetailLine := strings.Contains(msg, "[PROXY]") ||
		strings.Contains(msg, "[DNS]") ||
		strings.Contains(msg, "[DIRECT]") ||
		strings.Contains(msg, "[BLOCK]")
	if isDetailLine {
		return "", false
	}
	if strings.Contains(msg, "[ERROR]") || strings.Contains(msg, "[WARN]") {
		nl := ""
		if strings.HasSuffix(msg, "\r\n") {
			nl = "\r\n"
		} else if strings.HasSuffix(msg, "\n") {
			nl = "\n"
		}
		if idx := strings.Index(msg, " -> "); idx >= 0 {
			prefix := msg[:idx]
			rest := strings.TrimSuffix(msg[idx+4:], nl)
			return prefix + redactArrowRest(rest) + nl, true
		}
		if idx := strings.Index(msg, "dropping query "); idx >= 0 {
			if fromIdx := strings.Index(msg[idx:], " from "); fromIdx >= 0 {
				return msg[:idx] + "dropping query <redacted>" + msg[idx+fromIdx:], true
			}
			return msg[:idx] + "dropping query <redacted>" + nl, true
		}
	}
	return msg, true
}

func redactArrowRest(rest string) string {
	// 1. Proxied UDP DNS failure: "DNS <qname> (<type>) via <proxy> (<upstream>) failed: <err>"
	if strings.HasPrefix(rest, "DNS ") {
		if viaIdx := strings.Index(rest, " via "); viaIdx >= 0 {
			return " -> DNS <redacted>" + sanitizeErrTail(rest[viaIdx:])
		}
	}
	// 2. TCP-DNS failure: "TCP-DNS failed: <err>" or "TCP-DNS response length out of bounds (...)"
	if strings.HasPrefix(rest, "TCP-DNS ") {
		return " -> " + sanitizeErrTail(rest)
	}
	viaIdx := strings.Index(rest, " via ")
	parenIdx := strings.Index(rest, " (")
	// 3. Unresolved owner/image warnings: "<ip:port> (policy=...)" or "<ip:port> (matched via Default)"
	if parenIdx >= 0 && (viaIdx < 0 || parenIdx < viaIdx) {
		return " -> <redacted>" + rest[parenIdx:]
	}
	// 4. Proxied TCP dial failure: "<target:port> via <proxy> failed: <err>"
	if viaIdx >= 0 {
		return " -> <redacted>" + sanitizeErrTail(rest[viaIdx:])
	}
	// 5. Fail-closed fallback for any unknown future format containing " -> ".
	return " -> <redacted> (enable diagnostic log mode for target details)"
}

// sanitizeErrTail strips any target hostname/IP that an error string itself could echo
// while retaining the failure classification (EOF, timeout, socks5 code, HTTP status, etc.).
func sanitizeErrTail(tail string) string {
	for _, marker := range []string{"question mismatch:", "socks5 domain too long:"} {
		if idx := strings.Index(tail, marker); idx >= 0 {
			tail = tail[:idx+len(marker)] + " <redacted>"
		}
	}
	// Direct (non-proxy) dial tcp errors may include a remote resolver/target IP;
	// keep "dial proxy <local-proxy>: dial tcp <local-proxy>:" intact since proxy addr is local config.
	if !strings.Contains(tail, "dial proxy ") {
		if idx := strings.Index(tail, "dial tcp "); idx >= 0 {
			after := tail[idx+len("dial tcp "):]
			if sep := strings.Index(after, ": "); sep >= 0 {
				tail = tail[:idx+len("dial tcp ")] + "<redacted>" + after[sep:]
			}
		}
	}
	return tail
}

func advanceAtomicMax(target *atomic.Uint64, val uint64) {
	for {
		cur := target.Load()
		if val <= cur {
			return
		}
		if target.CompareAndSwap(cur, val) {
			return
		}
	}
}

func (l *SafeAsyncLogger) Write(p []byte) (int, error) {
	msg := string(p)
	l.sendMu.RLock()
	if !l.closed {
		seq := l.seq.Add(1)
		var diskMsg string
		var writeDisk bool
		if l.logPath != "" {
			diskMsg, writeDisk = l.formatForDisk(msg)
		}
		item := logItem{
			seq:       seq,
			raw:       msg,
			disk:      diskMsg,
			writeDisk: writeDisk,
		}
		select {
		case l.ch <- item:
		default:
			// Never block packet processing loops if disk or stdout stalls.
		}
	}
	l.sendMu.RUnlock()
	return len(p), nil
}

func (l *SafeAsyncLogger) loop() {
	defer close(l.done)
	for item := range l.ch {
		if l.sink != nil && item.seq > l.sinkDropUpTo.Load() {
			_, _ = io.WriteString(l.sink, item.raw)
		}
		if l.logPath != "" && item.writeDisk {
			l.writeDisk(item)
		}
		l.processed.Add(1)
	}
	l.fileMu.Lock()
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
	l.fileMu.Unlock()
}

func (l *SafeAsyncLogger) writeDisk(item logItem) {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	if item.seq <= l.diskDropUpTo.Load() {
		return
	}
	if l.file == nil {
		l.openFileLocked()
		if l.file == nil {
			return
		}
	}
	if l.writtenSize+int64(len(item.disk)) > l.maxBytes {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
		backup := l.logPath + ".1"
		_ = os.Remove(backup)
		_ = os.Rename(l.logPath, backup)
		l.writtenSize = 0
		l.openFileLocked()
		if l.file == nil {
			return
		}
	}
	n, err := io.WriteString(l.file, item.disk)
	if err == nil {
		l.writtenSize += int64(n)
	}
}

// ClearDiskLog removes the active disk log and rotated backup safely while the logger is running
// and advances the disk drop watermark so already-queued entries never recreate or repopulate it.
func (l *SafeAsyncLogger) ClearDiskLog() error {
	if l.logPath == "" {
		return nil
	}
	l.fileMu.Lock()
	defer l.fileMu.Unlock()

	l.sendMu.Lock()
	cutoff := l.seq.Load()
	advanceAtomicMax(&l.diskDropUpTo, cutoff)
	l.sendMu.Unlock()

	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	if err := os.Remove(l.logPath); err != nil && !os.IsNotExist(err) {
		// Fallback to truncate if file cannot be unlinked.
		if tErr := os.Truncate(l.logPath, 0); tErr != nil {
			return err
		}
	}
	_ = os.Remove(l.logPath + ".1")
	l.writtenSize = 0
	return nil
}

// DropQueuedSinkLogs advances the in-memory sink drop watermark to the latest sequence number
// so entries already queued before an in-memory log clear are not written to the sink.
func (l *SafeAsyncLogger) DropQueuedSinkLogs() {
	l.sendMu.Lock()
	cutoff := l.seq.Load()
	advanceAtomicMax(&l.sinkDropUpTo, cutoff)
	l.sendMu.Unlock()
}

// Close flushes queued logs and marks the logger closed so subsequent writes become safe no-ops.
func (l *SafeAsyncLogger) Close() {
	l.closeOnce.Do(func() {
		l.sendMu.Lock()
		l.closed = true
		close(l.ch)
		l.sendMu.Unlock()

		select {
		case <-l.done:
		case <-time.After(1500 * time.Millisecond):
		}
	})
}

// SetupAsyncLogger configures non-blocking logging to both console stdout and a rotating log file.
func SetupAsyncLogger(logPath string) (closeFn func()) {
	logger := NewSafeAsyncLogger(logPath, os.Stdout, defaultMaxLogBytes)
	log.SetOutput(logger)
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	if logPath != "" {
		_, _ = logger.Write([]byte(fmt.Sprintf("===== mini-proxifier session started %s =====\n", time.Now().Format(time.RFC3339))))
	}
	return logger.Close
}
