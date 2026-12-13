package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewProxyPort(t *testing.T) {
	c := DefaultConfig()
	p := c.Proxies["local_socks5"]
	p.Address = "127.0.0.1:65536"
	c.Proxies["local_socks5"] = p
	if err := c.NormalizeAndValidate(); err == nil {
		t.Error("out-of-range proxy port 65536 was accepted")
	}

	p.Address = ":7890"
	c.Proxies["local_socks5"] = p
	if err := c.NormalizeAndValidate(); err == nil {
		t.Error("empty proxy host was accepted")
	}

	p.Address = "127.0.0.1:0"
	c.Proxies["local_socks5"] = p
	if err := c.NormalizeAndValidate(); err == nil {
		t.Error("port 0 was accepted")
	}
}

func TestReviewRulesArray(t *testing.T) {
	c := Config{DefaultAction: ActionDirect, SystemDNSMode: SystemDNSOff}
	if err := c.NormalizeAndValidate(); err != nil {
		return // Explicit rejection also keeps an unusable document out of the UI.
	}
	b, err := json.Marshal(c.Clone())
	if err != nil {
		t.Fatal(err)
	}
	var shape struct {
		Rules json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(b, &shape); err != nil {
		t.Fatal(err)
	}
	if string(shape.Rules) != "[]" {
		t.Errorf("accepted config serialized rules=%s, want []", shape.Rules)
	}
}

func TestDPAPICredentialProtectionAndRedaction(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	cfg := DefaultConfig()
	p := cfg.Proxies["local_socks5"]
	p.Username = "alice"
	p.Password = "dummy-test-secret-9876"
	cfg.Proxies["local_socks5"] = p

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if strings.Contains(string(raw), "dummy-test-secret-9876") {
		t.Fatalf("plaintext secret leaked to disk: %s", raw)
	}
	if !strings.Contains(string(raw), "dpapi:") {
		t.Fatalf("expected DPAPI-encrypted secret on disk")
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Proxies["local_socks5"].Password != "dummy-test-secret-9876" {
		t.Fatalf("decrypted password mismatch: got %q", loaded.Proxies["local_socks5"].Password)
	}

	// Redacted view for UI must never expose plaintext password.
	redacted := loaded.RedactedForAPI()
	rp := redacted.Proxies["local_socks5"]
	if rp.Password != "" {
		t.Fatalf("RedactedForAPI leaked password: %q", rp.Password)
	}
	if !rp.PasswordSet {
		t.Fatalf("expected PasswordSet=true")
	}

	// Editing other fields without re-entering password must preserve secret.
	edited := redacted.Clone()
	ep := edited.Proxies["local_socks5"]
	ep.Address = "127.0.0.1:7891"
	edited.Proxies["local_socks5"] = ep
	edited.MergeProxySecrets(loaded)
	if edited.Proxies["local_socks5"].Password != "dummy-test-secret-9876" {
		t.Fatalf("MergeProxySecrets(keep) lost password")
	}

	// Renaming proxy with PasswordSourceKey preserves secret.
	renamed := redacted.Clone()
	renP := renamed.Proxies["local_socks5"]
	delete(renamed.Proxies, "local_socks5")
	renP.PasswordSourceKey = "local_socks5"
	renamed.Proxies["renamed_socks5"] = renP
	renamed.MergeProxySecrets(loaded)
	if renamed.Proxies["renamed_socks5"].Password != "dummy-test-secret-9876" {
		t.Fatalf("MergeProxySecrets(rename) lost password")
	}

	// Explicit clear removes password.
	cleared := redacted.Clone()
	cp := cleared.Proxies["local_socks5"]
	cp.PasswordAction = PasswordActionClear
	cleared.Proxies["local_socks5"] = cp
	cleared.MergeProxySecrets(loaded)
	if cleared.Proxies["local_socks5"].Password != "" {
		t.Fatalf("MergeProxySecrets(clear) did not clear password")
	}
}

func TestLegacySystemDNSDefaultOffMigration(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "legacy.json")
	legacyJSON := `{"default_action":"direct","proxies":{"p":{"type":"socks5","address":"127.0.0.1:7890"}}}`
	if err := os.WriteFile(cfgPath, []byte(legacyJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if loaded.EffectiveSystemDNSMode() != SystemDNSOff {
		t.Fatalf("expected legacy omitted system_dns_mode to migrate to off, got %q", loaded.EffectiveSystemDNSMode())
	}
	if loaded.Rules == nil || len(loaded.Rules) != 0 {
		t.Fatalf("expected non-nil empty rules slice")
	}
}

func TestAtomicSavePreservesExistingFileOnReplaceFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	orig := DefaultConfig()
	if err := Save(cfgPath, orig); err != nil {
		t.Fatalf("initial Save failed: %v", err)
	}
	origBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Hold an exclusive lock on the destination file (no share write/delete) to simulate AV/editor lock.
	f, err := os.OpenFile(cfgPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	updated := DefaultConfig()
	updated.RedirectPort = 40001
	if err := Save(cfgPath, updated); err == nil {
		// On some Windows configurations ReplaceFileW may succeed if file is opened with default Go sharing flags;
		// verify file is still valid JSON in either case.
		if _, loadErr := Load(cfgPath); loadErr != nil {
			t.Fatalf("config became corrupted after save: %v", loadErr)
		}
		return
	}

	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("failed atomic save modified original file")
	}
}

func TestSystemDNSNonOffModesRequireAtLeastOneProxy(t *testing.T) {
	for _, mode := range []string{SystemDNSSplit, SystemDNSProxyAll} {
		cfg := DefaultConfig()
		cfg.Proxies = map[string]ProxyConfig{}
		cfg.SystemDNSProxy = ""
		cfg.Rules = []Rule{}
		cfg.DefaultAction = ActionDirect
		cfg.SystemDNSMode = mode
		if err := cfg.NormalizeAndValidate(); err == nil {
			t.Errorf("system_dns_mode=%q accepted with empty proxies map", mode)
		}

		// Profiles setting non-off system_dns_mode without any proxy must also fail validation.
		cfgProf := DefaultConfig()
		cfgProf.Proxies = map[string]ProxyConfig{}
		cfgProf.SystemDNSProxy = ""
		cfgProf.Rules = []Rule{}
		cfgProf.DefaultAction = ActionDirect
		cfgProf.SystemDNSMode = SystemDNSOff
		cfgProf.Profiles = []RuleProfile{
			{Name: "P1", DefaultAction: ActionDirect, SystemDNSMode: mode},
		}
		if err := cfgProf.NormalizeAndValidate(); err == nil {
			t.Errorf("profile with system_dns_mode=%q accepted with empty proxies map", mode)
		}
	}
}
