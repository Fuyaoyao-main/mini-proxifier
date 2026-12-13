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
