package config

import (
	"encoding/json"
	"fmt"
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

// DefaultSystemDNSDirectDomains lists mainland China & local suffixes kept on local DNS
// in "split" mode so direct browsers (e.g. Edge) retain fast domestic CDN routing while
// all overseas/unlisted domains resolve remotely via proxy.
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
	"mi.com", "xiaomi.com", "huawei.com", "dingtalk.com",
	"meituan.com", "dianping.com", "ctrip.com", "pinduoduo.com",
	"csdn.net", "gitee.com", "cnblogs.com",
}

var alwaysLocalDNSSuffixes = []string{
	"lan", "local", "home.arpa", "localhost", "localdomain", "internal", "in-addr.arpa", "ip6.arpa",
}

// RuleProfile stores a named snapshot of routing rules and default policy (e.g. whitelist mode).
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
}

type Rule struct {
	Name      string   `json:"name"`
	Enabled   *bool    `json:"enabled,omitempty"` // nil means true
	Processes []string `json:"processes"`         // exe basename (e.g. "Antigravity.exe") or glob/path pattern
	Ports     []uint16 `json:"ports,omitempty"`
	Action    Action   `json:"action"`
	Proxy     string   `json:"proxy,omitempty"`
}

func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

type Config struct {
	RedirectPort             uint16                 `json:"redirect_port"`
	BypassPrivateIPs         bool                   `json:"bypass_private_ips"`
	SniffSNI                 bool                   `json:"sniff_sni"`
	SniffTimeoutMs           int                    `json:"sniff_timeout_ms"`
	LogLevel                 string                 `json:"log_level"`
	CloseToTray              *bool                  `json:"close_to_tray,omitempty"`
	DisableSystemProxy       bool                   `json:"disable_system_proxy"`
	RestoreSystemProxyOnStop *bool                  `json:"restore_system_proxy_on_stop,omitempty"`
	BlockQUICForProxy        *bool                  `json:"block_quic_for_proxy,omitempty"`
	BlockUDPForProxy         *bool                  `json:"block_udp_for_proxy,omitempty"`
	ProxyDNSForProxy         *bool                  `json:"proxy_dns_for_proxy,omitempty"`
	DNSUpstream              string                 `json:"dns_upstream,omitempty"`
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

const (
	DefaultDNSUpstream = "https://cloudflare-dns.com/dns-query"
)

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
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return strings.Trim(raw, "[]"), 53
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return host, 53
	}
	return host, uint16(p)
}

// EffectiveSystemDNSMode returns "off", "split", or "proxy_all".
func (c *Config) EffectiveSystemDNSMode() string {
	switch strings.ToLower(strings.TrimSpace(c.SystemDNSMode)) {
	case SystemDNSOff:
		return SystemDNSOff
	case SystemDNSProxyAll:
		return SystemDNSProxyAll
	default:
		return SystemDNSSplit
	}
}

// ResolveSystemDNSProxy selects the upstream proxy used for Windows Dnscache (svchost.exe) DNS proxying.
func (c *Config) ResolveSystemDNSProxy() (string, *ProxyConfig) {
	if c == nil || len(c.Proxies) == 0 {
		return "", nil
	}
	if key := strings.TrimSpace(c.SystemDNSProxy); key != "" {
		if p, ok := c.Proxies[key]; ok {
			cp := p
			return key, &cp
		}
	}
	if key := strings.TrimSpace(c.DefaultProxy); key != "" {
		if p, ok := c.Proxies[key]; ok {
			cp := p
			return key, &cp
		}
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

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// DefaultConfig returns a clean starter configuration for first-time launches.
func DefaultConfig() *Config {
	closeToTray := true
	restoreSysProxy := true
	blockQUIC := true
	blockUDP := true
	proxyDNS := true
	enabled := true
	return &Config{
		RedirectPort:             38990,
		BypassPrivateIPs:         true,
		SniffSNI:                 true,
		SniffTimeoutMs:           250,
		LogLevel:                 "info",
		CloseToTray:              &closeToTray,
		DisableSystemProxy:       false,
		RestoreSystemProxyOnStop: &restoreSysProxy,
		BlockQUICForProxy:        &blockQUIC,
		BlockUDPForProxy:         &blockUDP,
		ProxyDNSForProxy:         &proxyDNS,
		DNSUpstream:              DefaultDNSUpstream,
		SystemDNSMode:            SystemDNSSplit,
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

// Save validates cfg and atomically writes it to path as pretty-printed JSON.
func Save(path string, cfg *Config) error {
	cp := cfg.Clone()
	if err := cp.NormalizeAndValidate(); err != nil {
		return err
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write temp config %q: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		// Fallback direct write on Windows if file is briefly locked by AV.
		if err2 := os.WriteFile(path, data, 0o644); err2 != nil {
			return fmt.Errorf("save config %q: %w", path, err2)
		}
	}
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
	if src == nil {
		return nil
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
		}
		if r.Ports != nil {
			rc.Ports = append([]uint16(nil), r.Ports...)
		}
		dst[i] = rc
	}
	return dst
}

func (c *Config) NormalizeAndValidate() error {
	if c.RedirectPort == 0 {
		c.RedirectPort = 38990
	}
	if c.SniffTimeoutMs <= 0 {
		c.SniffTimeoutMs = 250
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	c.LogLevel = strings.ToLower(c.LogLevel)
	if c.DefaultAction == "" {
		c.DefaultAction = ActionDirect
	}
	if c.Proxies == nil {
		c.Proxies = make(map[string]ProxyConfig)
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
		host, portStr, err := net.SplitHostPort(c.DNSUpstream)
		if err != nil {
			// Allow bare IP or hostname without explicit port; default to :53.
			bare := strings.Trim(c.DNSUpstream, "[]")
			if bare == "" || strings.ContainsAny(bare, " \t/\\") {
				return fmt.Errorf("invalid dns_upstream %q", c.DNSUpstream)
			}
			c.DNSUpstream = net.JoinHostPort(bare, "53")
		} else {
			if strings.TrimSpace(host) == "" {
				return fmt.Errorf("invalid dns_upstream %q: empty host", c.DNSUpstream)
			}
			p, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil || p == 0 {
				return fmt.Errorf("invalid dns_upstream %q: invalid port", c.DNSUpstream)
			}
			c.DNSUpstream = net.JoinHostPort(strings.TrimSpace(host), strconv.FormatUint(p, 10))
		}
	}

	for name, p := range c.Proxies {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("proxy name cannot be empty")
		}
		p.Type = strings.ToLower(strings.TrimSpace(p.Type))
		if p.Type != "socks5" && p.Type != "http" {
			return fmt.Errorf("proxy %q: unsupported type %q (expected socks5 or http)", name, p.Type)
		}
		if _, _, err := net.SplitHostPort(p.Address); err != nil {
			return fmt.Errorf("proxy %q: invalid address %q: %w", name, p.Address, err)
		}
		c.Proxies[name] = p
	}

	c.SystemDNSMode = strings.ToLower(strings.TrimSpace(c.SystemDNSMode))
	if c.SystemDNSMode == "" {
		c.SystemDNSMode = SystemDNSSplit
	}
	switch c.SystemDNSMode {
	case SystemDNSOff, SystemDNSSplit, SystemDNSProxyAll:
	default:
		return fmt.Errorf("invalid system_dns_mode %q (expected off, split, or proxy_all)", c.SystemDNSMode)
	}
	c.SystemDNSProxy = strings.TrimSpace(c.SystemDNSProxy)
	if c.SystemDNSProxy != "" {
		if _, ok := c.Proxies[c.SystemDNSProxy]; !ok {
			return fmt.Errorf("system_dns_proxy %q is not defined", c.SystemDNSProxy)
		}
	}

	if err := c.validateRules(c.Rules, "rule"); err != nil {
		return err
	}

	c.DefaultAction = Action(strings.ToLower(strings.TrimSpace(string(c.DefaultAction))))
	if err := c.validateDefaultAction(c.DefaultAction, c.DefaultProxy, "default"); err != nil {
		return err
	}

	for i := range c.Profiles {
		prof := &c.Profiles[i]
		prof.Name = strings.TrimSpace(prof.Name)
		if prof.Name == "" {
			return fmt.Errorf("profile #%d: name cannot be empty", i+1)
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
		}
	}

	return nil
}

func (c *Config) validateRules(rules []Rule, label string) error {
	for i := range rules {
		r := &rules[i]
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
