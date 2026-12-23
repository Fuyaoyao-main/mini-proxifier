package config

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Action string

const (
	ActionDirect Action = "direct"
	ActionProxy  Action = "proxy"
	ActionBlock  Action = "block"
)

const (
	SystemDNSOff      = "off"
	SystemDNSSplit    = "split"
	SystemDNSProxyAll = "proxy_all"
)

const (
	UnresolvedOwnerDirect = "direct"
	UnresolvedOwnerBlock  = "block"
)

const (
	PasswordActionKeep    = "keep"
	PasswordActionReplace = "replace"
	PasswordActionClear   = "clear"
)

const (
	DoHFailoverOff          = "off"
	DoHFailoverSameProvider = "same_provider"
	DoHFailoverPublic       = "public"
)

const (
	CurrentSchemaVersion = 2
	DefaultDNSUpstream   = "https://cloudflare-dns.com/dns-query"
)

// DefaultSystemDNSDirectDomains lists mainland China & local suffixes kept on local DNS
// in "split" mode when the user explicitly opts into system DNS interception.
var DefaultSystemDNSDirectDomains = []string{
	"cn",
	"qq.com", "weixin.qq.com", "wechat.com", "gtimg.com", "qpic.cn",
	"baidu.com", "bdimg.com", "bdstatic.com", "bcebos.com",
	"taobao.com", "tmall.com", "alicdn.com", "aliyun.com", "aliyuncs.com", "alipay.com",
	"jd.com", "360buyimg.com",
	"bilibili.com", "hdslb.com", "bilivideo.com", "biliapi.net",
	"zhihu.com", "zhimg.com",
	"douyin.com", "bytedance.com", "byteimg.com", "toutiao.com", "feishu.cn",
	"163.com", "126.net", "netease.com",
	"sina.com", "weibo.com",
	"mi.com", "xiaomi.com", "huawei.com", "lenovo.com", "lenovomm.com", "dingtalk.com",
	"meituan.com", "dianping.com", "ctrip.com", "pinduoduo.com",
	"csdn.net", "gitee.com", "cnblogs.com",
	// Domestic DoH/DNS endpoints used by local proxy clients (Clash/FlClash/Mihomo) to prevent bootstrap deadlocks.
	"doh.pub", "dot.pub", "dns.pub", "alidns.com",
}

var alwaysLocalDNSSuffixes = []string{
	"lan", "local", "home.arpa", "localhost", "localdomain", "internal", "in-addr.arpa", "ip6.arpa",
}

// RuleProfile stores a named snapshot of routing rules and default policy.
type RuleProfile struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	Rules         []Rule `json:"rules"`
	DefaultAction Action `json:"default_action"`
	DefaultProxy  string `json:"default_proxy,omitempty"`
	SystemDNSMode string `json:"system_dns_mode,omitempty"`
}

type ProxyConfig struct {
	Type     string `json:"type"` // "socks5" or "http"
	Address  string `json:"address"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`

	// API-only metadata fields (never persisted to disk).
	PasswordSet       bool   `json:"password_set,omitempty"`
	PasswordAction    string `json:"password_action,omitempty"`     // "keep" (default), "replace", "clear"
	PasswordSourceKey string `json:"password_source_key,omitempty"` // original proxy key when renaming
}

type Rule struct {
	Name      string   `json:"name"`
	Enabled   *bool    `json:"enabled,omitempty"` // nil means true
	Processes []string `json:"processes"`         // exe basename (e.g. "curl.exe") or glob/path pattern
	Ports     []uint16 `json:"ports,omitempty"`
	Action    Action   `json:"action"`
	Proxy     string   `json:"proxy,omitempty"`
}

func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

type Config struct {
	SchemaVersion            int                    `json:"schema_version,omitempty"`
	RedirectPort             uint16                 `json:"redirect_port"`
	BypassPrivateIPs         bool                   `json:"bypass_private_ips"`
	SniffSNI                 bool                   `json:"sniff_sni"`
	SniffTimeoutMs           int                    `json:"sniff_timeout_ms"`
	LogLevel                 string                 `json:"log_level"`
	PersistConnectionLogs    bool                   `json:"persist_connection_logs,omitempty"`
	DiagnosticUntilMs        int64                  `json:"diagnostic_until_ms,omitempty"`
	CloseToTray              *bool                  `json:"close_to_tray,omitempty"`
	DisableSystemProxy       bool                   `json:"disable_system_proxy"`
	RestoreSystemProxyOnStop *bool                  `json:"restore_system_proxy_on_stop,omitempty"`
	BlockQUICForProxy        *bool                  `json:"block_quic_for_proxy,omitempty"`
	BlockUDPForProxy         *bool                  `json:"block_udp_for_proxy,omitempty"`
	ProxyDNSForProxy         *bool                  `json:"proxy_dns_for_proxy,omitempty"`
	UnresolvedOwnerPolicy    string                 `json:"unresolved_owner_policy,omitempty"`
	StrictDualStack          bool                   `json:"strict_dual_stack,omitempty"`
	DNSUpstream              string                 `json:"dns_upstream,omitempty"`
	DoHFailoverPolicy        string                 `json:"doh_failover_policy,omitempty"`
	SystemDNSMode            string                 `json:"system_dns_mode,omitempty"`
	SystemDNSProxy           string                 `json:"system_dns_proxy,omitempty"`
	SystemDNSDirectDomains   []string               `json:"system_dns_direct_domains,omitempty"`
	Proxies                  map[string]ProxyConfig `json:"proxies"`
	Rules                    []Rule                 `json:"rules"`
	DefaultAction            Action                 `json:"default_action"`
	DefaultProxy             string                 `json:"default_proxy,omitempty"`
	ActiveProfile            string                 `json:"active_profile,omitempty"`
	Profiles                 []RuleProfile          `json:"profiles,omitempty"`
}

func (c *Config) ShouldCloseToTray() bool {
	return c.CloseToTray == nil || *c.CloseToTray
}

func (c *Config) ShouldRestoreSystemProxy() bool {
	return c.RestoreSystemProxyOnStop == nil || *c.RestoreSystemProxyOnStop
}

func (c *Config) ShouldBlockQUICForProxy() bool {
	return c.BlockQUICForProxy == nil || *c.BlockQUICForProxy
}

func (c *Config) ShouldBlockUDPForProxy() bool {
	return c.BlockUDPForProxy == nil || *c.BlockUDPForProxy
}

func (c *Config) ShouldProxyDNSForProxy() bool {
	return c.ProxyDNSForProxy == nil || *c.ProxyDNSForProxy
}

// EffectiveUnresolvedOwnerPolicy returns "direct" or "block".
func (c *Config) EffectiveUnresolvedOwnerPolicy() string {
	switch strings.ToLower(strings.TrimSpace(c.UnresolvedOwnerPolicy)) {
	case UnresolvedOwnerBlock:
		return UnresolvedOwnerBlock
	default:
		return UnresolvedOwnerDirect
	}
}

// ValidateHostPort validates a host:port string ensuring a non-empty valid host and port in 1..65535.
func ValidateHostPort(raw string) (string, uint16, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, fmt.Errorf("address cannot be empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", 0, err
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	if strings.ContainsAny(host, " \t\r\n/\\@") {
		return "", 0, fmt.Errorf("invalid host %q", host)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return "", 0, fmt.Errorf("invalid port %q (expected 1-65535)", portStr)
	}
	return host, uint16(p), nil
}

// IsDoHUpstream reports whether DNSUpstream is configured as an HTTPS DoH endpoint.
func (c *Config) IsDoHUpstream() bool {
	raw := strings.TrimSpace(c.DNSUpstream)
	return raw == "" || strings.HasPrefix(strings.ToLower(raw), "https://")
}

// EffectiveDoHURL returns the normalized DoH endpoint URL when IsDoHUpstream() is true.
func (c *Config) EffectiveDoHURL() string {
	raw := strings.TrimSpace(c.DNSUpstream)
	if raw == "" {
		return DefaultDNSUpstream
	}
	return raw
}

// EffectiveDNSUpstream returns the normalized host and port of the upstream DNS server
// (for DoH URLs, returns the HTTPS host and port 443 for telemetry/display).
func (c *Config) EffectiveDNSUpstream() (string, uint16) {
	raw := strings.TrimSpace(c.DNSUpstream)
	if raw == "" {
		raw = DefaultDNSUpstream
	}
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			if pStr := u.Port(); pStr != "" {
				if p, err := strconv.ParseUint(pStr, 10, 16); err == nil && p > 0 {
					return u.Hostname(), uint16(p)
				}
			}
			return u.Hostname(), 443
		}
		return "cloudflare-dns.com", 443
	}
	host, port, err := ValidateHostPort(raw)
	if err != nil {
		return strings.Trim(raw, "[]"), 53
	}
	return host, port
}

// EffectiveSystemDNSMode returns "off", "split", or "proxy_all".
// When omitted or unrecognized, it safely defaults to "off" so Windows shared DNS
// is never silently hijacked without explicit opt-in.
func (c *Config) EffectiveSystemDNSMode() string {
	switch strings.ToLower(strings.TrimSpace(c.SystemDNSMode)) {
	case SystemDNSSplit:
		return SystemDNSSplit
	case SystemDNSProxyAll:
		return SystemDNSProxyAll
	default:
		return SystemDNSOff
	}
}

// EffectiveDoHFailoverPolicy returns "off", "same_provider" (default), or "public".
func (c *Config) EffectiveDoHFailoverPolicy() string {
	if c == nil {
		return DoHFailoverSameProvider
	}
	switch strings.ToLower(strings.TrimSpace(c.DoHFailoverPolicy)) {
	case DoHFailoverOff:
		return DoHFailoverOff
	case DoHFailoverPublic:
		return DoHFailoverPublic
	default:
		return DoHFailoverSameProvider
	}
}

func resolveProxyKeyExactFirst(proxies map[string]ProxyConfig, raw string) (string, ProxyConfig, bool) {
	if raw == "" || len(proxies) == 0 {
		return "", ProxyConfig{}, false
	}
	if p, ok := proxies[raw]; ok {
		return raw, p, true
	}
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		if p, ok := proxies[trimmed]; ok {
			return trimmed, p, true
		}
	}
	return "", ProxyConfig{}, false
}

// ResolveSystemDNSProxy selects the upstream proxy used for Windows Dnscache (svchost.exe) DNS proxying.
func (c *Config) ResolveSystemDNSProxy() (string, *ProxyConfig) {
	if c == nil || len(c.Proxies) == 0 {
		return "", nil
	}
	if key, p, ok := resolveProxyKeyExactFirst(c.Proxies, c.SystemDNSProxy); ok {
		cp := p
		return key, &cp
	}
	if key, p, ok := resolveProxyKeyExactFirst(c.Proxies, c.DefaultProxy); ok {
		cp := p
		return key, &cp
	}
	keys := make([]string, 0, len(c.Proxies))
	for k := range c.Proxies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	p := c.Proxies[keys[0]]
	return keys[0], &p
}

// ShouldDirectSystemDNS reports whether a system Dnscache query for qname should stay on local DNS
// in "split" mode (LAN single-label hosts, local reserved suffixes, and domestic direct suffixes).
func (c *Config) ShouldDirectSystemDNS(qname string) bool {
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if q == "" || !strings.Contains(q, ".") {
		return true
	}
	for _, suf := range alwaysLocalDNSSuffixes {
		if matchDomainSuffix(q, suf) {
			return true
		}
	}
	suffixes := c.SystemDNSDirectDomains
	if len(suffixes) == 0 {
		suffixes = DefaultSystemDNSDirectDomains
	}
	for _, raw := range suffixes {
		suf := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(raw), "."), "*."))
		suf = strings.TrimPrefix(suf, ".")
		if suf == "" {
			continue
		}
		if matchDomainSuffix(q, suf) {
			return true
		}
	}
	return false
}

func matchDomainSuffix(qname, suffix string) bool {
	if qname == suffix {
		return true
	}
	return len(qname) > len(suffix) && strings.HasSuffix(qname, "."+suffix)
}

type MatchResult struct {
	RuleName string
	Action   Action
	ProxyKey string
	Proxy    *ProxyConfig
}

// RedactedForAPI returns a deep copy safe to expose to the UI/HTTP API:
// proxy passwords are stripped and replaced with PasswordSet=true/false.
func (c *Config) RedactedForAPI() *Config {
	cp := c.Clone()
	if cp == nil {
		return nil
	}
	for k, p := range cp.Proxies {
		p.PasswordSet = p.Password != ""
		p.Password = ""
		p.PasswordAction = ""
		p.PasswordSourceKey = ""
		cp.Proxies[k] = p
	}
	return cp
}

// MergeProxySecrets reconciles incoming API proxy configs (where passwords may be redacted)
// against existing persisted secrets, supporting keep, replace, clear, and proxy renames.
func (c *Config) MergeProxySecrets(existing *Config) {
	if c == nil {
		return
	}
	for k, p := range c.Proxies {
		action := strings.ToLower(strings.TrimSpace(p.PasswordAction))
		srcKey := p.PasswordSourceKey
		if srcKey == "" {
			srcKey = k
		} else if existing != nil {
			if _, ok := existing.Proxies[srcKey]; !ok {
				if trimmed := strings.TrimSpace(srcKey); trimmed != "" {
					srcKey = trimmed
				}
			}
		}

		switch action {
		case PasswordActionClear:
			p.Password = ""
		case PasswordActionReplace:
			// Keep incoming p.Password as-is (may be empty if user replaced with empty).
		default:
			// Keep existing secret when incoming password is empty.
			if p.Password == "" && existing != nil {
				if prev, ok := existing.Proxies[srcKey]; ok {
					p.Password = prev.Password
				}
			}
		}
		p.PasswordSet = false
		p.PasswordAction = ""
		p.PasswordSourceKey = ""
		c.Proxies[k] = p
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	// Explicit migration notice for legacy configs before schema v2.
	if cfg.SchemaVersion < CurrentSchemaVersion {
		if strings.TrimSpace(cfg.SystemDNSMode) == "" {
			cfg.SystemDNSMode = SystemDNSOff
			log.Printf("[INFO]  Migrated legacy config schema v%d -> v%d: system_dns_mode defaulted to %q (opt-in)",
				cfg.SchemaVersion, CurrentSchemaVersion, SystemDNSOff)
		}
		cfg.SchemaVersion = CurrentSchemaVersion
	}

	// Decrypt DPAPI-protected proxy passwords on load.
	for name, p := range cfg.Proxies {
		plain, legacyPlain, err := UnprotectSecret(p.Password)
		if err != nil {
			return nil, fmt.Errorf("proxy %q: %w", name, err)
		}
		if legacyPlain {
			log.Printf("[WARN]  Proxy %q password is stored in legacy plaintext; it will be DPAPI-encrypted on next save.", name)
		}
		p.Password = plain
		p.PasswordSet = false
		p.PasswordAction = ""
		p.PasswordSourceKey = ""
		cfg.Proxies[name] = p
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// DefaultConfig returns a clean starter configuration for first-time launches.
// Windows shared DNS interception (system_dns_mode) is OFF by default and requires explicit opt-in.
func DefaultConfig() *Config {
	closeToTray := true
	restoreSysProxy := true
	blockQUIC := true
	blockUDP := true
	proxyDNS := true
	enabled := true
	return &Config{
		SchemaVersion:            CurrentSchemaVersion,
		RedirectPort:             38990,
		BypassPrivateIPs:         true,
		SniffSNI:                 true,
		SniffTimeoutMs:           250,
		LogLevel:                 "info",
		PersistConnectionLogs:    false,
		CloseToTray:              &closeToTray,
		DisableSystemProxy:       false,
		RestoreSystemProxyOnStop: &restoreSysProxy,
		BlockQUICForProxy:        &blockQUIC,
		BlockUDPForProxy:         &blockUDP,
		ProxyDNSForProxy:         &proxyDNS,
		UnresolvedOwnerPolicy:    UnresolvedOwnerDirect,
		DNSUpstream:              DefaultDNSUpstream,
		SystemDNSMode:            SystemDNSOff,
		SystemDNSProxy:           "local_socks5",
		Proxies: map[string]ProxyConfig{
			"local_socks5": {
				Type:    "socks5",
				Address: "127.0.0.1:7890",
			},
		},
		Rules: []Rule{
			{
				Name:      "ExampleRule",
				Enabled:   &enabled,
				Processes: []string{"curl.exe"},
				Action:    ActionProxy,
				Proxy:     "local_socks5",
			},
		},
		DefaultAction: ActionDirect,
	}
}

// Save validates cfg, encrypts proxy secrets with Windows DPAPI, and atomically writes
// pretty-printed JSON to path using a unique temp file in the same directory.
// If atomic replacement fails, the original file is left untouched and an error is returned.
func Save(path string, cfg *Config) error {
	cp := cfg.Clone()
	if cp == nil {
		return fmt.Errorf("config cannot be nil")
	}
	if err := cp.NormalizeAndValidate(); err != nil {
		return err
	}
	cp.SchemaVersion = CurrentSchemaVersion

	// Protect passwords with DPAPI and strip API-only transient fields before marshaling.
	for name, p := range cp.Proxies {
		if p.Password != "" {
			enc, err := ProtectSecret(p.Password)
			if err != nil {
				return fmt.Errorf("encrypt proxy %q password: %w", name, err)
			}
			p.Password = enc
		}
		p.PasswordSet = false
		p.PasswordAction = ""
		p.PasswordSourceKey = ""
		cp.Proxies[name] = p
	}

	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, err)
	}

	tmpFile, err := os.CreateTemp(dir, ".mini-proxifier-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config in %q: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp config %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp config %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp config %q: %w", tmpPath, err)
	}

	if err := atomicReplaceFile(tmpPath, path); err != nil {
		return fmt.Errorf("atomic replace config %q: %w", path, err)
	}
	cleanupTmp = false
	return nil
}

// Clone returns a deep copy safe for concurrent hot-reload.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	out := *c
	if c.CloseToTray != nil {
		v := *c.CloseToTray
		out.CloseToTray = &v
	}
	if c.RestoreSystemProxyOnStop != nil {
		v := *c.RestoreSystemProxyOnStop
		out.RestoreSystemProxyOnStop = &v
	}
	if c.BlockQUICForProxy != nil {
		v := *c.BlockQUICForProxy
		out.BlockQUICForProxy = &v
	}
	if c.BlockUDPForProxy != nil {
		v := *c.BlockUDPForProxy
		out.BlockUDPForProxy = &v
	}
	if c.ProxyDNSForProxy != nil {
		v := *c.ProxyDNSForProxy
		out.ProxyDNSForProxy = &v
	}
	if c.SystemDNSDirectDomains != nil {
		out.SystemDNSDirectDomains = append([]string(nil), c.SystemDNSDirectDomains...)
	}
	out.Proxies = make(map[string]ProxyConfig, len(c.Proxies))
	for k, v := range c.Proxies {
		out.Proxies[k] = v
	}
	out.Rules = cloneRules(c.Rules)
	if c.Profiles != nil {
		out.Profiles = make([]RuleProfile, len(c.Profiles))
		for i, prof := range c.Profiles {
			pc := prof
			pc.Rules = cloneRules(prof.Rules)
			out.Profiles[i] = pc
		}
	}
	return &out
}

func cloneRules(src []Rule) []Rule {
	if len(src) == 0 {
		return []Rule{}
	}
	dst := make([]Rule, len(src))
	for i, r := range src {
		rc := r
		if r.Enabled != nil {
			v := *r.Enabled
			rc.Enabled = &v
		}
		if r.Processes != nil {
			rc.Processes = append([]string(nil), r.Processes...)
		} else {
			rc.Processes = []string{}
		}
		if len(r.Ports) > 0 {
			rc.Ports = append([]uint16(nil), r.Ports...)
		} else {
			rc.Ports = nil
		}
		dst[i] = rc
	}
	return dst
}

func (c *Config) NormalizeAndValidate() error {
	if c.SchemaVersion == 0 {
		c.SchemaVersion = CurrentSchemaVersion
	}
	if c.RedirectPort == 0 {
		c.RedirectPort = 38990
	}
	if c.SniffTimeoutMs <= 0 {
		c.SniffTimeoutMs = 250
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	if c.LogLevel != "info" && c.LogLevel != "debug" {
		return fmt.Errorf("invalid log_level %q (expected info or debug)", c.LogLevel)
	}
	if c.DefaultAction == "" {
		c.DefaultAction = ActionDirect
	}
	if c.Proxies == nil {
		c.Proxies = make(map[string]ProxyConfig)
	}
	if c.Rules == nil {
		c.Rules = []Rule{}
	}

	c.UnresolvedOwnerPolicy = strings.ToLower(strings.TrimSpace(c.UnresolvedOwnerPolicy))
	if c.UnresolvedOwnerPolicy == "" {
		c.UnresolvedOwnerPolicy = UnresolvedOwnerDirect
	}
	switch c.UnresolvedOwnerPolicy {
	case UnresolvedOwnerDirect, UnresolvedOwnerBlock:
	default:
		return fmt.Errorf("invalid unresolved_owner_policy %q (expected direct or block)", c.UnresolvedOwnerPolicy)
	}

	c.DNSUpstream = strings.TrimSpace(c.DNSUpstream)
	if c.DNSUpstream == "" {
		c.DNSUpstream = DefaultDNSUpstream
	} else if strings.HasPrefix(strings.ToLower(c.DNSUpstream), "https://") {
		u, err := url.Parse(c.DNSUpstream)
		if err != nil || u.Scheme != "https" || strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("invalid DoH dns_upstream %q", c.DNSUpstream)
		}
		if pStr := u.Port(); pStr != "" {
			p, err := strconv.ParseUint(pStr, 10, 16)
			if err != nil || p == 0 {
				return fmt.Errorf("invalid DoH dns_upstream %q: invalid port", c.DNSUpstream)
			}
		}
	} else {
		if _, _, err := net.SplitHostPort(c.DNSUpstream); err != nil {
			// Allow bare IP or hostname without explicit port; default to :53.
			bare := strings.Trim(c.DNSUpstream, "[]")
			if bare == "" || strings.ContainsAny(bare, " \t\r\n/\\@") {
				return fmt.Errorf("invalid dns_upstream %q", c.DNSUpstream)
			}
			c.DNSUpstream = net.JoinHostPort(bare, "53")
		}
		host, port, err := ValidateHostPort(c.DNSUpstream)
		if err != nil {
			return fmt.Errorf("invalid dns_upstream %q: %w", c.DNSUpstream, err)
		}
		c.DNSUpstream = net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
	}

	for name, p := range c.Proxies {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("proxy name cannot be empty")
		}
		p.Type = strings.ToLower(strings.TrimSpace(p.Type))
		if p.Type != "socks5" && p.Type != "http" {
			return fmt.Errorf("proxy %q: unsupported type %q (expected socks5 or http)", name, p.Type)
		}
		host, port, err := ValidateHostPort(p.Address)
		if err != nil {
			return fmt.Errorf("proxy %q: invalid address %q: %w", name, p.Address, err)
		}
		p.Address = net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
		c.Proxies[name] = p
	}

	c.DoHFailoverPolicy = strings.ToLower(strings.TrimSpace(c.DoHFailoverPolicy))
	if c.DoHFailoverPolicy == "" {
		c.DoHFailoverPolicy = DoHFailoverSameProvider
	}
	switch c.DoHFailoverPolicy {
	case DoHFailoverOff, DoHFailoverSameProvider, DoHFailoverPublic:
	default:
		return fmt.Errorf("invalid doh_failover_policy %q (expected off, same_provider, or public)", c.DoHFailoverPolicy)
	}

	c.SystemDNSMode = strings.ToLower(strings.TrimSpace(c.SystemDNSMode))
	if c.SystemDNSMode == "" {
		c.SystemDNSMode = SystemDNSOff
	}
	switch c.SystemDNSMode {
	case SystemDNSOff, SystemDNSSplit, SystemDNSProxyAll:
	default:
		return fmt.Errorf("invalid system_dns_mode %q (expected off, split, or proxy_all)", c.SystemDNSMode)
	}
	if c.SystemDNSProxy != "" {
		if resolved, _, ok := resolveProxyKeyExactFirst(c.Proxies, c.SystemDNSProxy); ok {
			c.SystemDNSProxy = resolved
		} else {
			c.SystemDNSProxy = strings.TrimSpace(c.SystemDNSProxy)
			if c.SystemDNSProxy != "" {
				return fmt.Errorf("system_dns_proxy %q is not defined", c.SystemDNSProxy)
			}
		}
	}
	if c.SystemDNSMode != SystemDNSOff && len(c.Proxies) == 0 {
		return fmt.Errorf("system_dns_mode %q requires at least one defined proxy", c.SystemDNSMode)
	}

	if err := c.validateRules(c.Rules, "rule"); err != nil {
		return err
	}

	c.DefaultAction = Action(strings.ToLower(strings.TrimSpace(string(c.DefaultAction))))
	if err := c.validateDefaultAction(c.DefaultAction, c.DefaultProxy, "default"); err != nil {
		return err
	}

	seenProfiles := make(map[string]struct{}, len(c.Profiles))
	for i := range c.Profiles {
		prof := &c.Profiles[i]
		prof.Name = strings.TrimSpace(prof.Name)
		if prof.Name == "" {
			return fmt.Errorf("profile #%d: name cannot be empty", i+1)
		}
		if _, dup := seenProfiles[prof.Name]; dup {
			return fmt.Errorf("duplicate profile name %q", prof.Name)
		}
		seenProfiles[prof.Name] = struct{}{}
		if prof.Rules == nil {
			prof.Rules = []Rule{}
		}
		if err := c.validateRules(prof.Rules, fmt.Sprintf("profile %q rule", prof.Name)); err != nil {
			return err
		}
		if prof.DefaultAction == "" {
			prof.DefaultAction = ActionDirect
		}
		prof.DefaultAction = Action(strings.ToLower(strings.TrimSpace(string(prof.DefaultAction))))
		if err := c.validateDefaultAction(prof.DefaultAction, prof.DefaultProxy, fmt.Sprintf("profile %q default", prof.Name)); err != nil {
			return err
		}
		if prof.SystemDNSMode != "" {
			prof.SystemDNSMode = strings.ToLower(strings.TrimSpace(prof.SystemDNSMode))
			switch prof.SystemDNSMode {
			case SystemDNSOff, SystemDNSSplit, SystemDNSProxyAll:
			default:
				return fmt.Errorf("profile %q: invalid system_dns_mode %q", prof.Name, prof.SystemDNSMode)
			}
			if prof.SystemDNSMode != SystemDNSOff && len(c.Proxies) == 0 {
				return fmt.Errorf("profile %q: system_dns_mode %q requires at least one defined proxy", prof.Name, prof.SystemDNSMode)
			}
		}
	}

	return nil
}

func (c *Config) validateRules(rules []Rule, label string) error {
	for i := range rules {
		r := &rules[i]
		if r.Processes == nil {
			r.Processes = []string{}
		}
		for _, pt := range r.Ports {
			if pt == 0 {
				return fmt.Errorf("%s %q: invalid port 0 (expected 1-65535)", label, r.Name)
			}
		}
		r.Action = Action(strings.ToLower(strings.TrimSpace(string(r.Action))))
		switch r.Action {
		case ActionDirect, ActionBlock:
		case ActionProxy:
			if _, ok := c.Proxies[r.Proxy]; !ok {
				return fmt.Errorf("%s %q: unknown proxy %q", label, r.Name, r.Proxy)
			}
		default:
			return fmt.Errorf("%s %q: invalid action %q", label, r.Name, r.Action)
		}
	}
	return nil
}

func (c *Config) validateDefaultAction(action Action, proxyKey, label string) error {
	switch action {
	case ActionDirect, ActionBlock:
	case ActionProxy:
		if _, ok := c.Proxies[proxyKey]; !ok {
			return fmt.Errorf("%s_action is proxy, but proxy %q is not defined", label, proxyKey)
		}
	default:
		return fmt.Errorf("invalid %s_action %q", label, action)
	}
	return nil
}

// Match evaluates enabled rules in order for a given process basename, full path, and destination port.
func (c *Config) Match(procName, procPath string, dstPort uint16) MatchResult {
	nameLower := strings.ToLower(strings.TrimSpace(procName))
	pathLower := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(procPath), "/", `\`))

	for _, r := range c.Rules {
		if !r.IsEnabled() {
			continue
		}
		if !matchProcessList(r.Processes, nameLower, pathLower) {
			continue
		}
		if len(r.Ports) > 0 && !containsPort(r.Ports, dstPort) {
			continue
		}
		res := MatchResult{
			RuleName: r.Name,
			Action:   r.Action,
			ProxyKey: r.Proxy,
		}
		if r.Action == ActionProxy {
			p := c.Proxies[r.Proxy]
			res.Proxy = &p
		}
		return res
	}

	res := MatchResult{
		RuleName: "Default",
		Action:   c.DefaultAction,
		ProxyKey: c.DefaultProxy,
	}
	if c.DefaultAction == ActionProxy {
		p := c.Proxies[c.DefaultProxy]
		res.Proxy = &p
	}
	return res
}

func matchProcessList(patterns []string, nameLower, pathLower string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, raw := range patterns {
		pat := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "/", `\`))
		if pat == "" {
			continue
		}
		if pat == "*" {
			return true
		}
		if strings.Contains(pat, `\`) {
			// Full path match (glob or exact)
			if pathLower == "" {
				continue
			}
			if ok, _ := filepath.Match(pat, pathLower); ok {
				return true
			}
			if strings.HasPrefix(pat, "*") && strings.HasSuffix(pat, "*") {
				sub := strings.Trim(pat, "*")
				if sub != "" && strings.Contains(pathLower, sub) {
					return true
				}
			}
		} else {
			// Basename match (exact or glob like "antigravity*.exe")
			if nameLower == pat {
				return true
			}
			if ok, _ := filepath.Match(pat, nameLower); ok {
				return true
			}
		}
	}
	return false
}

func containsPort(ports []uint16, p uint16) bool {
	for _, v := range ports {
		if v == p {
			return true
		}
	}
	return false
}
