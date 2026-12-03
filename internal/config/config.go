package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

type Action string

const (
	ActionDirect Action = "direct"
	ActionProxy  Action = "proxy"
	ActionBlock  Action = "block"
)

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
	Proxies                  map[string]ProxyConfig `json:"proxies"`
	Rules                    []Rule                 `json:"rules"`
	DefaultAction            Action                 `json:"default_action"`
	DefaultProxy             string                 `json:"default_proxy,omitempty"`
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
	out.Proxies = make(map[string]ProxyConfig, len(c.Proxies))
	for k, v := range c.Proxies {
		out.Proxies[k] = v
	}
	out.Rules = make([]Rule, len(c.Rules))
	for i, r := range c.Rules {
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
		out.Rules[i] = rc
	}
	return &out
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

	for i := range c.Rules {
		r := &c.Rules[i]
		r.Action = Action(strings.ToLower(strings.TrimSpace(string(r.Action))))
		switch r.Action {
		case ActionDirect, ActionBlock:
		case ActionProxy:
			if _, ok := c.Proxies[r.Proxy]; !ok {
				return fmt.Errorf("rule %q: unknown proxy %q", r.Name, r.Proxy)
			}
		default:
			return fmt.Errorf("rule %q: invalid action %q", r.Name, r.Action)
		}
	}

	c.DefaultAction = Action(strings.ToLower(strings.TrimSpace(string(c.DefaultAction))))
	switch c.DefaultAction {
	case ActionDirect, ActionBlock:
	case ActionProxy:
		if _, ok := c.Proxies[c.DefaultProxy]; !ok {
			return fmt.Errorf("default_action is proxy, but default_proxy %q is not defined", c.DefaultProxy)
		}
	default:
		return fmt.Errorf("invalid default_action %q", c.DefaultAction)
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
