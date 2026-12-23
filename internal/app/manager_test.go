package app

import (
	"errors"
	"path/filepath"
	"testing"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/windivert"
)

func TestManagerVersionConflictAndSecretPreservation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store := telemetry.NewStore()
	defer store.Close()

	mgr, err := NewManager(cfgPath, "", store)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if mgr.SavedConfigVersion() != 1 {
		t.Fatalf("initial saved version = %d, want 1", mgr.SavedConfigVersion())
	}

	// Save a dummy password on version 1 -> advances to version 2.
	c1 := mgr.RedactedConfig()
	p := c1.Proxies["local_socks5"]
	p.Password = "test-only-dummy-pw"
	p.PasswordAction = config.PasswordActionReplace
	c1.Proxies["local_socks5"] = p

	saved, ver, err := mgr.SaveAndApplyConfig(1, c1)
	if err != nil {
		t.Fatalf("SaveAndApplyConfig v1 failed: %v", err)
	}
	if ver != 2 {
		t.Fatalf("ver = %d, want 2", ver)
	}
	if saved.Proxies["local_socks5"].Password != "" || !saved.Proxies["local_socks5"].PasswordSet {
		t.Fatalf("saved API config must redact password and set PasswordSet=true: %+v", saved.Proxies["local_socks5"])
	}

	// Stale submit with expectedVersion=1 MUST be rejected with conflict!
	if _, curVer, err := mgr.SaveAndApplyConfig(1, c1); err == nil {
		t.Fatal("expected stale version conflict error")
	} else if _, ok := IsVersionConflict(err); !ok || curVer != 2 {
		t.Fatalf("expected ErrConfigVersionConflict(current=2), got err=%v curVer=%d", err, curVer)
	}

	// Updating another field with version 2 must preserve the stored password.
	c2 := mgr.RedactedConfig()
	c2.SniffTimeoutMs = 400
	if _, ver3, err := mgr.SaveAndApplyConfig(2, c2); err != nil || ver3 != 3 {
		t.Fatalf("SaveAndApplyConfig v2 failed: err=%v ver=%d", err, ver3)
	}
	if mgr.Config().Proxies["local_socks5"].Password != "test-only-dummy-pw" {
		t.Fatal("saving unrelated field lost stored password")
	}
}

func TestManagerEmergencyCleanupReportsDriverFailureTruthfully(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store := telemetry.NewStore()
	defer store.Close()

	mgr, err := NewManager(cfgPath, "", store)
	if err != nil {
		t.Fatal(err)
	}
	mgr.unloadDriverFn = func() (windivert.UnloadResult, error) {
		return windivert.UnloadResult{
			Existed: true,
			Stopped: false,
			Deleted: false,
			Error:   "access denied",
		}, errors.New("access denied")
	}

	res := mgr.EmergencyCleanup()
	if res.OK {
		t.Fatalf("EmergencyCleanup reported OK=true despite driver unload failure: %+v", res)
	}
	if res.Driver.Deleted || res.Message == "" {
		t.Fatalf("unexpected cleanup result: %+v", res)
	}
}

func TestManagerNewFailsIfInitialConfigDirUnwritable(t *testing.T) {
	dir := t.TempDir()
	// Use a file path as a parent directory so MkdirAll/Save fails deterministically.
	blockingFile := filepath.Join(dir, "not-a-dir")
	if err := config.Save(blockingFile, config.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	store := telemetry.NewStore()
	defer store.Close()

	badCfgPath := filepath.Join(blockingFile, "config.json")
	if _, err := NewManager(badCfgPath, "", store); err == nil {
		t.Fatal("expected NewManager to return error when initial default config save fails")
	}
}

func TestManagerEmergencyCleanupConflictIsNotSuccess(t *testing.T) {
	mgr := &Manager{
		lastSysProxyConf: "Skipped auto-restore of ProxyEnable because ProxyServer changed externally",
		unloadDriverFn: func() (windivert.UnloadResult, error) {
			return windivert.UnloadResult{Stopped: true, Deleted: true}, nil
		},
	}
	res := mgr.EmergencyCleanup()
	if res.SysProxyRestored || res.OK {
		t.Fatalf("skipped restoration must not report success: restored=%v ok=%v conflict=%q",
			res.SysProxyRestored, res.OK, res.SysProxyConflict)
	}
	if res.SysProxyConflict == "" || res.Message == "" {
		t.Fatalf("expected conflict detail and message, got %+v", res)
	}
}

func TestManagerLiteralDPAPIPrefixPasswordRoundTrip(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	mgr, err := NewManager(cfgPath, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, literal := range []string{"dpapi:demo!", "dpapi:", "dpapi:QUFBQQ=="} {
		c := mgr.Config()
		p := c.Proxies["local_socks5"]
		p.Password = literal
		p.PasswordAction = config.PasswordActionReplace
		c.Proxies["local_socks5"] = p

		if _, _, err := mgr.SaveAndApplyConfig(mgr.SavedConfigVersion(), c); err != nil {
			t.Fatalf("SaveAndApplyConfig(%q) failed: %v", literal, err)
		}
		loaded, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load after saving %q failed: %v", literal, err)
		}
		if loaded.Proxies["local_socks5"].Password != literal {
			t.Fatalf("literal password mismatch: got %q, want %q", loaded.Proxies["local_socks5"].Password, literal)
		}
	}
}

func TestManagerCrossInstanceStaleWriterRejected(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "shared.json")
	a, err := NewManager(cfgPath, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewManager(cfgPath, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	x, y := a.Config(), b.Config()
	oldVer := b.SavedConfigVersion()
	x.RedirectPort = 39001
	y.SniffTimeoutMs = 517

	if _, _, err := a.SaveAndApplyConfig(a.SavedConfigVersion(), x); err != nil {
		t.Fatalf("writer A save failed: %v", err)
	}
	if _, curVer, err := b.SaveAndApplyConfig(oldVer, y); err == nil {
		t.Fatal("stale writer B unexpectedly succeeded and overwrote writer A")
	} else if _, ok := IsVersionConflict(err); !ok || curVer <= oldVer {
		t.Fatalf("expected ErrConfigVersionConflict with bumped version, got err=%v curVer=%d", err, curVer)
	}

	// Verify writer A's persisted change survived intact.
	onDisk, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk.RedirectPort != 39001 {
		t.Fatalf("writer A RedirectPort was clobbered: got %d, want 39001", onDisk.RedirectPort)
	}

	// After conflict refresh, writer B can retry cleanly with the updated version.
	refreshed := b.Config()
	if refreshed.RedirectPort != 39001 {
		t.Fatalf("writer B did not reload latest disk config on conflict: got port %d", refreshed.RedirectPort)
	}
	refreshed.SniffTimeoutMs = 517
	if _, _, err := b.SaveAndApplyConfig(b.SavedConfigVersion(), refreshed); err != nil {
		t.Fatalf("refreshed writer B save failed: %v", err)
	}
	finalCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if finalCfg.RedirectPort != 39001 || finalCfg.SniffTimeoutMs != 517 {
		t.Fatalf("merged final config mismatch: port=%d sniff=%d", finalCfg.RedirectPort, finalCfg.SniffTimeoutMs)
	}
}

func TestManagerClearMemoryLogsDropsQueuedSink(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store := telemetry.NewStore()
	defer store.Close()

	mgr, err := NewManager(cfgPath, "", store)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	dropped := false
	mgr.SetDropQueuedSinkLogsFunc(func() {
		dropped = true
	})
	store.AddLog("INFO", "before-clear-entry")
	if len(store.Logs(0)) == 0 {
		t.Fatal("expected initial log entry")
	}

	mgr.ClearMemoryLogs()
	if !dropped {
		t.Fatal("ClearMemoryLogs did not invoke DropQueuedSinkLogs hook")
	}
	if got := store.Logs(0); len(got) != 0 {
		t.Fatalf("expected store logs empty after ClearMemoryLogs, got %d", len(got))
	}
}
