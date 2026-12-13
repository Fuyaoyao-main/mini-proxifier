package console

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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

	for i := 0; i < 10; i++ {
		_, _ = logger.Write([]byte("[PROXY] test-line-for-rotation-check-0123456789\n"))
	}
	time.Sleep(50 * time.Millisecond)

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

	logger := NewSafeAsyncLogger(logPath, &mem, 4096)
	_, _ = logger.Write([]byte("[READY] engine started\n"))
	_, _ = logger.Write([]byte("[ERROR]  curl.exe (PID 1) -> secret-err.example.test:443 via local_socks5 failed: timeout\n"))
	_, _ = logger.Write([]byte("[WARN]  Unresolved TCP socket owner -> 198.51.100.77:443 (policy=direct)\n"))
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
	for _, forbidden := range []string{"secret-err.example.test", "198.51.100.77", "secret-dns.example.test"} {
		if strings.Contains(disk, forbidden) {
			t.Errorf("default disk log leaked target %q: %s", forbidden, disk)
		}
	}
	if !strings.Contains(disk, "[READY] engine started") || !strings.Contains(disk, "Fatal engine loop error") {
		t.Errorf("lifecycle/system logs missing from disk log: %s", disk)
	}
	if !strings.Contains(disk, "<redacted>") {
		t.Errorf("expected redacted placeholder for connection error on disk: %s", disk)
	}
}
