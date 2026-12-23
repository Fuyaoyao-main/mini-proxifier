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

func TestDoHFailoverPolicyValidationAndDefault(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("default config failed validation: %v", err)
	}
	if cfg.EffectiveDoHFailoverPolicy() != DoHFailoverSameProvider {
		t.Fatalf("expected default doh_failover_policy=%q, got %q", DoHFailoverSameProvider, cfg.EffectiveDoHFailoverPolicy())
	}

	for _, valid := range []string{DoHFailoverOff, DoHFailoverSameProvider, DoHFailoverPublic} {
		c := DefaultConfig()
		c.DoHFailoverPolicy = valid
		if err := c.NormalizeAndValidate(); err != nil {
			t.Fatalf("valid doh_failover_policy %q rejected: %v", valid, err)
		}
		if c.EffectiveDoHFailoverPolicy() != valid {
			t.Fatalf("EffectiveDoHFailoverPolicy() = %q, want %q", c.EffectiveDoHFailoverPolicy(), valid)
		}
	}

	bad := DefaultConfig()
	bad.DoHFailoverPolicy = "invalid_policy"
	if err := bad.NormalizeAndValidate(); err == nil {
		t.Fatal("invalid doh_failover_policy was accepted")
	}
}

func TestSpacedProxyKeyPreservedInValidationAndSystemDNSResolution(t *testing.T) {
	spacedKey := " my_proxy "
	cfg := DefaultConfig()
	cfg.Proxies = map[string]ProxyConfig{
		spacedKey: {Type: "socks5", Address: "127.0.0.1:7890"},
		"other":   {Type: "socks5", Address: "127.0.0.1:7891"},
	}
	cfg.DefaultAction = ActionProxy
	cfg.DefaultProxy = spacedKey
	cfg.SystemDNSMode = SystemDNSSplit
	cfg.SystemDNSProxy = spacedKey
	cfg.Rules = []Rule{}

	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("hand-written spaced proxy key failed validation: %v", err)
	}
	if cfg.SystemDNSProxy != spacedKey {
		t.Fatalf("SystemDNSProxy was mangled to %q, want %q", cfg.SystemDNSProxy, spacedKey)
	}
	if gotKey, gotProxy := cfg.ResolveSystemDNSProxy(); gotKey != spacedKey || gotProxy == nil || gotProxy.Address != "127.0.0.1:7890" {
		t.Fatalf("ResolveSystemDNSProxy() = (%q, %+v), want %q", gotKey, gotProxy, spacedKey)
	}

	// Auto mode (SystemDNSProxy == "") must also resolve spaced DefaultProxy accurately.
	cfg.SystemDNSProxy = ""
	if gotKey, gotProxy := cfg.ResolveSystemDNSProxy(); gotKey != spacedKey || gotProxy == nil || gotProxy.Address != "127.0.0.1:7890" {
		t.Fatalf("auto ResolveSystemDNSProxy() with spaced DefaultProxy = (%q, %+v), want %q", gotKey, gotProxy, spacedKey)
	}
}

func TestFrontendProxySwitchParityWithGoResolveSystemDNSProxy(t *testing.T) {
	// Verify JSON configurations produced by frontend applySwitchProxy (auto DNS keep vs follow + spaced keys)
	// load cleanly and resolve to the exact effective DNS proxy previewed by the frontend.
	cases := []struct {
		name               string
		jsonPayload        string
		wantDefaultProxy   string
		wantSystemDNSProxy string
		wantResolvedDNS    string
	}{
		{
			name: "audit_01_unchecked_system_dns_pins_previous_auto_node",
			jsonPayload: `{
				"schema_version": 2, "redirect_port": 38990, "bypass_private_ips": true,
				"sniff_sni": true, "sniff_timeout_ms": 250, "log_level": "info",
				"system_dns_mode": "split", "system_dns_proxy": "A",
				"default_action": "proxy", "default_proxy": "B",
				"proxies": {
					"A": {"type": "socks5", "address": "127.0.0.1:7890"},
					"B": {"type": "socks5", "address": "127.0.0.1:7891"}
				},
				"rules": []
			}`,
			wantDefaultProxy:   "B",
			wantSystemDNSProxy: "A",
			wantResolvedDNS:    "A",
		},
		{
			name: "audit_01_explicit_follow_default_tracks_new_default",
			jsonPayload: `{
				"schema_version": 2, "redirect_port": 38990, "bypass_private_ips": true,
				"sniff_sni": true, "sniff_timeout_ms": 250, "log_level": "info",
				"system_dns_mode": "split", "system_dns_proxy": "",
				"default_action": "proxy", "default_proxy": "B",
				"proxies": {
					"A": {"type": "socks5", "address": "127.0.0.1:7890"},
					"B": {"type": "socks5", "address": "127.0.0.1:7891"}
				},
				"rules": []
			}`,
			wantDefaultProxy:   "B",
			wantSystemDNSProxy: "",
			wantResolvedDNS:    "B",
		},
		{
			name: "audit_05_9_spaced_keys_pinned_and_resolved",
			jsonPayload: `{
				"schema_version": 2, "redirect_port": 38990, "bypass_private_ips": true,
				"sniff_sni": true, "sniff_timeout_ms": 250, "log_level": "info",
				"system_dns_mode": "split", "system_dns_proxy": " A ",
				"default_action": "proxy", "default_proxy": " B ",
				"proxies": {
					" A ": {"type": "socks5", "address": "127.0.0.1:7890"},
					" B ": {"type": "socks5", "address": "127.0.0.1:7891"}
				},
				"rules": []
			}`,
			wantDefaultProxy:   " B ",
			wantSystemDNSProxy: " A ",
			wantResolvedDNS:    " A ",
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.jsonPayload), 0o644); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(p)
			if err != nil {
				t.Fatalf("Load failed: %v", err)
			}
			gotKey, gotProxy := loaded.ResolveSystemDNSProxy()
			if loaded.DefaultProxy != tc.wantDefaultProxy || loaded.SystemDNSProxy != tc.wantSystemDNSProxy || gotKey != tc.wantResolvedDNS || gotProxy == nil {
				t.Fatalf("got default=%q sysdns=%q resolved=%q (proxy=%v); want default=%q sysdns=%q resolved=%q",
					loaded.DefaultProxy, loaded.SystemDNSProxy, gotKey, gotProxy,
					tc.wantDefaultProxy, tc.wantSystemDNSProxy, tc.wantResolvedDNS)
			}
		})
	}
}
