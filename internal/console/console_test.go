package console

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSafeAsyncLoggerNoPanicAfterCloseAndPrivacyFilter(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	var mem bytes.Buffer

	logger := NewSafeAsyncLogger(logPath, &mem, 512)

	// Default mode: lifecycle logs hit disk; per-connection [PROXY] / [DNS] do NOT hit disk.
	_, _ = logger.Write([]byte("[READY] engine started\n"))
	_, _ = logger.Write([]byte("[PROXY] curl.exe -> secret.example.test:443\n"))
	_, _ = logger.Write([]byte("[DNS]   curl.exe -> secret.example.test (A)\n"))

	// Close logger, then write again -> MUST NOT panic!
	logger.Close()
	_, _ = logger.Write([]byte("[WARN] late goroutine log after close\n"))

	if !strings.Contains(mem.String(), "secret.example.test") {
		t.Fatal("in-memory sink should receive live connection logs")
	}
	diskBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read disk log: %v", err)
	}
	if !strings.Contains(string(diskBytes), "[READY]") {
		t.Fatalf("expected lifecycle log on disk, got %q", diskBytes)
	}
	if strings.Contains(string(diskBytes), "secret.example.test") {
		t.Fatalf("default disk log leaked visited destination hostname: %q", diskBytes)
	}
}

func TestSafeAsyncLoggerRotationAndClearDisk(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "rotate.log")

	logger := NewSafeAsyncLogger(logPath, nil, 128)
	logger.SetPersistConnectionDetails(false, time.Now().Add(time.Minute).UnixMilli())

	const lines = 10
	for i := 0; i < lines; i++ {
		_, _ = logger.Write([]byte("[PROXY] test-line-for-rotation-check-0123456789\n"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for logger.processed.Load() < lines && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := logger.processed.Load(); got < lines {
		t.Fatalf("timed out waiting for async logger to process %d lines (processed=%d)", lines, got)
	}

	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup log %s.1 to exist: %v", logPath, err)
	}
	if err := logger.ClearDiskLog(); err != nil {
		t.Fatalf("ClearDiskLog failed: %v", err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("expected main disk log removed after ClearDiskLog, err=%v", err)
	}
	if _, err := os.Stat(logPath + ".1"); !os.IsNotExist(err) {
		t.Fatalf("expected backup disk log removed after ClearDiskLog, err=%v", err)
	}
	logger.Close()
}

func TestSafeAsyncLoggerRedactsConnectionErrorAndWarnTargetsByDefault(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "privacy-err.log")
	var mem bytes.Buffer

	logger := NewSafeAsyncLogger(logPath, &mem, 8192)
	_, _ = logger.Write([]byte("[READY] engine started\n"))
	_, _ = logger.Write([]byte("[ERROR]  curl.exe (PID 1) -> secret-err.example.test:443 via local_socks5 failed: socks5 connect failed (reply code 0x05)\n"))
	_, _ = logger.Write([]byte("[ERROR]  svchost.exe (PID 2) -> DNS secret-doh.example.test (A) via nano (cloudflare-dns.com:443) failed: doh request: Post \"https://cloudflare-dns.com/dns-query\": context deadline exceeded\n"))
	_, _ = logger.Write([]byte("[ERROR]  svchost.exe (PID 2) -> DNS secret-mismatch.example.test (A) via nano (cloudflare-dns.com:443) failed: invalid doh dns payload: dns response question mismatch: got evil.test/1/1, want secret-mismatch.example.test/1/1\n"))
	_, _ = logger.Write([]byte("[ERROR]  svchost.exe (PID 2) -> TCP-DNS failed: dial tcp 203.0.113.53:53: i/o timeout\n"))
	_, _ = logger.Write([]byte("[ERROR]  curl.exe (PID 1) -> huge.example.test:443 via nano failed: socks5 domain too long: huge.example.test\n"))
	_, _ = logger.Write([]byte("[WARN]  Unresolved TCP socket owner -> 198.51.100.77:443 (policy=direct)\n"))
	_, _ = logger.Write([]byte("[WARN]  Unresolved process image for PID 999 on TCP -> 198.51.100.88:443 (matched via Default)\n"))
	_, _ = logger.Write([]byte("[WARN]  DNS proxy concurrency limit reached; dropping query secret-dns.example.test (A) from curl.exe (PID 1)\n"))
	_, _ = logger.Write([]byte("[ERROR] Fatal engine loop error, triggering automatic shutdown: synthetic error\n"))
	logger.Close()

	// In-memory sink retains full details for live UI diagnostics.
	if !strings.Contains(mem.String(), "secret-err.example.test") || !strings.Contains(mem.String(), "secret-dns.example.test") {
		t.Fatalf("in-memory sink missing full diagnostic log lines: %q", mem.String())
	}

	diskBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read disk log: %v", err)
	}
	disk := string(diskBytes)
	for _, forbidden := range []string{
		"secret-err.example.test",
		"secret-doh.example.test",
		"secret-mismatch.example.test",
		"evil.test",
		"203.0.113.53",
		"huge.example.test",
		"198.51.100.77",
		"198.51.100.88",
		"secret-dns.example.test",
	} {
		if strings.Contains(disk, forbidden) {
			t.Errorf("default disk log leaked target %q: %s", forbidden, disk)
		}
	}
	for _, required := range []string{
		"[READY] engine started",
		"Fatal engine loop error",
		"-> <redacted> via local_socks5 failed: socks5 connect failed (reply code 0x05)",
		"-> DNS <redacted> via nano (cloudflare-dns.com:443) failed: doh request: Post \"https://cloudflare-dns.com/dns-query\": context deadline exceeded",
		"dns response question mismatch: <redacted>",
		"-> TCP-DNS failed: dial tcp <redacted>: i/o timeout",
		"socks5 domain too long: <redacted>",
		"Unresolved TCP socket owner -> <redacted> (policy=direct)",
		"Unresolved process image for PID 999 on TCP -> <redacted> (matched via Default)",
		"dropping query <redacted> from curl.exe (PID 1)",
	} {
		if !strings.Contains(disk, required) {
			t.Errorf("expected diagnostic reason %q to be preserved on disk, got:\n%s", required, disk)
		}
	}
}

// blockingSink deterministically blocks the logger's consumer goroutine on its first Write
// so subsequent Write calls remain buffered in SafeAsyncLogger.ch without relying on sleeps.
type blockingSink struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	entered  chan struct{}
	release  chan struct{}
	notifyCh chan struct{}
	blockOne sync.Once
	relOnce  sync.Once
}

func newBlockingSink() *blockingSink {
	return &blockingSink{
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
		notifyCh: make(chan struct{}, 1),
	}
}

func (s *blockingSink) Write(p []byte) (int, error) {
	s.blockOne.Do(func() {
		close(s.entered)
		<-s.release
	})
	s.mu.Lock()
	n, err := s.buf.Write(p)
	s.mu.Unlock()
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
	return n, err
}

func (s *blockingSink) Release() {
	s.relOnce.Do(func() {
		close(s.release)
	})
}

func (s *blockingSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *blockingSink) WaitForSubstring(sub string, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		if strings.Contains(s.String(), sub) {
			return true
		}
		select {
		case <-s.notifyCh:
		case <-timer.C:
			return strings.Contains(s.String(), sub)
		}
	}
}

func TestSafeAsyncLoggerDiagnosticModeNotRetroactive(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "diag-non-retroactive.log")
	sink := newBlockingSink()
	logger := NewSafeAsyncLogger(logPath, sink, 8192)
	defer func() {
		sink.Release()
		logger.Close()
	}()

	// Block the consumer goroutine inside sink.Write so subsequent entries stay queued in logger.ch.
	_, _ = logger.Write([]byte("[READY] blocker-entry\n"))
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for logger loop to enter blocking sink")
	}

	// Enqueue sensitive records while diagnostic persistence is OFF.
	_, _ = logger.Write([]byte("[PROXY] curl.exe -> pre-diag-proxy.example.test:443\n"))
	_, _ = logger.Write([]byte("[DNS]   curl.exe -> pre-diag-dns.example.test (A)\n"))
	_, _ = logger.Write([]byte("[ERROR]  curl.exe (PID 1) -> pre-diag-err.example.test:443 via local_socks5 failed: i/o timeout\n"))

	// Enable diagnostic persistence BEFORE releasing the queued entries.
	logger.SetPersistConnectionDetails(true, 0)
	sink.Release()

	// Write a new record AFTER enabling diagnostic persistence.
	_, _ = logger.Write([]byte("[PROXY] curl.exe -> post-diag-proxy.example.test:443\n"))
	logger.Close()

	diskBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read disk log: %v", err)
	}
	disk := string(diskBytes)

	for _, forbidden := range []string{
		"pre-diag-proxy.example.test",
		"pre-diag-dns.example.test",
		"pre-diag-err.example.test",
	} {
		if strings.Contains(disk, forbidden) {
			t.Fatalf("diagnostic mode retroactively persisted pre-enable target %q:\n%s", forbidden, disk)
		}
	}
	if !strings.Contains(disk, "-> <redacted> via local_socks5 failed: i/o timeout") {
		t.Fatalf("expected redacted pre-enable error reason to remain on disk, got:\n%s", disk)
	}
	if !strings.Contains(disk, "post-diag-proxy.example.test:443") {
		t.Fatalf("expected post-enable [PROXY] record to be written to disk, got:\n%s", disk)
	}
}

func TestSafeAsyncLoggerClearDiskLogDropsQueuedEntries(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "clear-watermark.log")
	sink := newBlockingSink()
	logger := NewSafeAsyncLogger(logPath, sink, 8192)
	defer func() {
		sink.Release()
		logger.Close()
	}()

	// Hold consumer goroutine before it reaches writeDisk for the first entry.
	_, _ = logger.Write([]byte("[READY] queued-before-clear-0\n"))
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for logger loop to enter blocking sink")
	}

	// Queue additional disk-eligible entries prior to ClearDiskLog.
	_, _ = logger.Write([]byte("[READY] queued-before-clear-1\n"))
	_, _ = logger.Write([]byte("[WARN]  queued-before-clear-2\n"))
	_, _ = logger.Write([]byte("[ERROR] queued-before-clear-3\n"))

	if err := logger.ClearDiskLog(); err != nil {
		t.Fatalf("ClearDiskLog failed: %v", err)
	}

	// Release the consumer and enqueue a non-disk-persisted [PROXY] marker so we can
	// deterministically observe when all pre-clear items have finished processing.
	sink.Release()
	_, _ = logger.Write([]byte("[PROXY] sync-after-clear-marker\n"))
	if !sink.WaitForSubstring("sync-after-clear-marker", time.Second) {
		t.Fatal("timed out waiting for logger loop to drain pre-clear entries")
	}

	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		data, _ := os.ReadFile(logPath)
		t.Fatalf("expected disk log to stay absent after draining pre-clear entries, err=%v content=%q", err, string(data))
	}

	// New entries written after ClearDiskLog must still persist to disk normally.
	_, _ = logger.Write([]byte("[READY] persisted-after-clear\n"))
	logger.Close()

	diskBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read disk log after post-clear write: %v", err)
	}
	disk := string(diskBytes)
	if !strings.Contains(disk, "persisted-after-clear") {
		t.Fatalf("expected post-clear entry on disk, got %q", disk)
	}
	for _, stale := range []string{
		"queued-before-clear-0",
		"queued-before-clear-1",
		"queued-before-clear-2",
		"queued-before-clear-3",
	} {
		if strings.Contains(disk, stale) {
			t.Fatalf("stale pre-clear entry %q leaked back to disk:\n%s", stale, disk)
		}
	}
}

func TestSafeAsyncLoggerDropQueuedSinkLogs(t *testing.T) {
	sink := newBlockingSink()
	logger := NewSafeAsyncLogger("", sink, 8192)
	defer func() {
		sink.Release()
		logger.Close()
	}()

	// Block consumer on the first entry so subsequent entries stay queued in logger.ch.
	_, _ = logger.Write([]byte("[READY] sink-blocker\n"))
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for logger loop to enter blocking sink")
	}

	_, _ = logger.Write([]byte("[PROXY] queued-old-sink-1\n"))
	_, _ = logger.Write([]byte("[PROXY] queued-old-sink-2\n"))
	_, _ = logger.Write([]byte("[READY] queued-old-sink-3\n"))

	logger.DropQueuedSinkLogs()
	sink.Release()

	_, _ = logger.Write([]byte("[READY] post-drop-new-sink\n"))
	logger.Close()

	out := sink.String()
	for _, stale := range []string{
		"queued-old-sink-1",
		"queued-old-sink-2",
		"queued-old-sink-3",
	} {
		if strings.Contains(out, stale) {
			t.Fatalf("dropped queued entry %q still reached sink:\n%s", stale, out)
		}
	}
	if !strings.Contains(out, "post-drop-new-sink") {
		t.Fatalf("expected post-drop entry to reach sink, got:\n%s", out)
	}
}
