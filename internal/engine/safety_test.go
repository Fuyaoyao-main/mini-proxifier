package engine

import (
	"fmt"
	"net"
	"os"
	"testing"

	"mini-proxifier/internal/config"
)

func TestKernelSystemDefaultBypass(t *testing.T) {
	if !isKernelSystemDefaultBypass(4, config.MatchResult{RuleName: "Default", Action: config.ActionProxy}) {
		t.Fatal("expected PID 4 matching Default->proxy to be bypassed for kernel tunnel safety")
	}
	if isKernelSystemDefaultBypass(4, config.MatchResult{RuleName: "ExplicitSystemRule", Action: config.ActionProxy}) {
		t.Fatal("expected explicit non-Default rule for System to still be honored")
	}
	if isKernelSystemDefaultBypass(4, config.MatchResult{RuleName: "Default", Action: config.ActionBlock}) {
		t.Fatal("expected Default->block not to be treated as Default->proxy")
	}
	if isKernelSystemDefaultBypass(12345, config.MatchResult{RuleName: "Default", Action: config.ActionProxy}) {
		t.Fatal("expected normal user-space PID not to trigger kernel System bypass")
	}
}

func TestExtractLocalProxyPortsAndRefresh(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	cfg := config.DefaultConfig()
	cfg.Proxies = map[string]config.ProxyConfig{
		"local1": {Type: "socks5", Address: fmt.Sprintf("127.0.0.1:%d", port)},
		"local2": {Type: "http", Address: fmt.Sprintf("localhost:%d", port)},
		"remote": {Type: "socks5", Address: "192.168.1.99:7890"},
	}

	ports := extractLocalProxyPorts(cfg)
	if len(ports) != 1 || ports[0] != uint16(port) {
		t.Fatalf("extractLocalProxyPorts = %v, want [%d]", ports, port)
	}

	// Simulate another process owning the listener by setting selfPID to a different value.
	eng := New(cfg)
	eng.selfPID = uint32(os.Getpid()) + 999999
	eng.refreshLocalProxyPIDs(cfg)

	if !eng.isLocalProxyPID(uint32(os.Getpid())) {
		t.Fatalf("expected listener PID %d to be automatically detected as local proxy PID", os.Getpid())
	}
}
