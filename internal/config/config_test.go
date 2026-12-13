package config

import "testing"

func TestRuleMatching(t *testing.T) {
	cfg := &Config{
		Proxies: map[string]ProxyConfig{
			"nano": {Type: "socks5", Address: "127.0.0.1:65532"},
		},
		Rules: []Rule{
			{Name: "BypassNano", Processes: []string{"nano.exe"}, Action: ActionDirect},
			{Name: "Antigravity", Processes: []string{"Antigravity.exe", "language_server.exe"}, Action: ActionProxy, Proxy: "nano"},
			{Name: "PathMatch", Processes: []string{`*\customapp\*`}, Ports: []uint16{443}, Action: ActionBlock},
		},
		DefaultAction: ActionDirect,
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate failed: %v", err)
	}

	m1 := cfg.Match("LANGUAGE_SERVER.EXE", `C:\Users\admin\AppData\Local\Programs\antigravity\resources\bin\language_server.exe`, 443)
	if m1.Action != ActionProxy || m1.ProxyKey != "nano" {
		t.Fatalf("unexpected match for language_server: %+v", m1)
	}

	m2 := cfg.Match("nano.exe", `D:\Program Files\Nano\nano.exe`, 443)
	if m2.Action != ActionDirect || m2.RuleName != "BypassNano" {
		t.Fatalf("unexpected match for nano: %+v", m2)
	}

	m3 := cfg.Match("tool.exe", `D:\Apps\CustomApp\tool.exe`, 443)
	if m3.Action != ActionBlock {
		t.Fatalf("expected block for path+port match, got %+v", m3)
	}

	m4 := cfg.Match("tool.exe", `D:\Apps\CustomApp\tool.exe`, 80)
	if m4.Action != ActionDirect || m4.RuleName != "Default" {
		t.Fatalf("expected Default direct for non-matching port, got %+v", m4)
	}
}

func TestDNSUpstreamNormalization(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNSUpstream = ""
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("default dns_upstream failed: %v", err)
	}
	if cfg.DNSUpstream != DefaultDNSUpstream || !cfg.IsDoHUpstream() {
		t.Fatalf("expected default DoH upstream %q, got %q", DefaultDNSUpstream, cfg.DNSUpstream)
	}
	host, port := cfg.EffectiveDNSUpstream()
	if host != "cloudflare-dns.com" || port != 443 {
		t.Fatalf("unexpected DoH EffectiveDNSUpstream: %s:%d", host, port)
	}

	cfg.DNSUpstream = "https://dns.google/dns-query"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("custom DoH dns_upstream failed: %v", err)
	}
	if !cfg.IsDoHUpstream() {
		t.Fatal("expected IsDoHUpstream=true")
	}

	cfg.DNSUpstream = "8.8.8.8"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("bare IPv4 dns_upstream failed: %v", err)
	}
	if cfg.IsDoHUpstream() {
		t.Fatal("expected IsDoHUpstream=false for IPv4 TCP DNS")
	}
	host, port = cfg.EffectiveDNSUpstream()
	if host != "8.8.8.8" || port != 53 {
		t.Fatalf("unexpected EffectiveDNSUpstream: %s:%d", host, port)
	}

	cfg.DNSUpstream = "2606:4700:4700::1111"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("bare IPv6 dns_upstream failed: %v", err)
	}
	host, port = cfg.EffectiveDNSUpstream()
	if host != "2606:4700:4700::1111" || port != 53 {
		t.Fatalf("unexpected IPv6 EffectiveDNSUpstream: %s:%d", host, port)
	}

	cfg.DNSUpstream = "9.9.9.9:5353"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("custom port dns_upstream failed: %v", err)
	}
	host, port = cfg.EffectiveDNSUpstream()
	if host != "9.9.9.9" || port != 5353 {
		t.Fatalf("unexpected custom port EffectiveDNSUpstream: %s:%d", host, port)
	}

	cfg.DNSUpstream = "1.1.1.1:99999"
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("expected error for out-of-range dns_upstream port")
	}
}

func TestSystemDNSSplitAndProfiles(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("default config validate failed: %v", err)
	}
	if cfg.EffectiveSystemDNSMode() != SystemDNSOff {
		t.Fatalf("expected default system_dns_mode=off, got %q", cfg.EffectiveSystemDNSMode())
	}
	cfg.SystemDNSMode = SystemDNSSplit
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("split config validate failed: %v", err)
	}
	if cfg.EffectiveSystemDNSMode() != SystemDNSSplit {
		t.Fatalf("expected system_dns_mode=split, got %q", cfg.EffectiveSystemDNSMode())
	}

	directCases := []string{
		"www.baidu.com",
		"baidu.com.",
		"api.bilibili.com",
		"foo.bar.cn",
		"DESKTOP-MYPC",
		"router.lan",
		"printer.local",
	}
	for _, host := range directCases {
		if !cfg.ShouldDirectSystemDNS(host) {
			t.Errorf("expected %q to stay direct in split mode", host)
		}
	}

	proxyCases := []string{
		"gemini.google.com",
		"api.anthropic.com",
		"chatgpt.com",
		"api.github.com",
		"notcn.com",
		"myqq.com",
		"k3sq4iacc7rsebz5ubandi-1.d.ip.net.coffee",
	}
	for _, host := range proxyCases {
		if cfg.ShouldDirectSystemDNS(host) {
			t.Errorf("expected %q to be proxied in split mode", host)
		}
	}

	// Profile validation and deep clone
	cfg.Profiles = []RuleProfile{
		{
			Name:          "严格白名单",
			Description:   "仅允许国内软件直连",
			Rules:         []Rule{{Name: "Edge", Processes: []string{"msedge.exe"}, Action: ActionDirect}},
			DefaultAction: ActionProxy,
			DefaultProxy:  "local_socks5",
			SystemDNSMode: SystemDNSProxyAll,
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid profile failed: %v", err)
	}
	cloned := cfg.Clone()
	cloned.Profiles[0].Rules[0].Processes[0] = "changed.exe"
	if cfg.Profiles[0].Rules[0].Processes[0] != "msedge.exe" {
		t.Fatal("Clone() did not deep-copy profile rules")
	}
}
