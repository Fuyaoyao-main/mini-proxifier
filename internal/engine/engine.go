package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/sniff"
	"mini-proxifier/internal/sysproxy"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/upstream"
	"mini-proxifier/internal/windivert"
)

const (
	ipProtoTCP uint8 = 6
	ipProtoUDP uint8 = 17

	defaultRelayHalfCloseTimeout = 10 * time.Second
	defaultRelayIdleTimeout      = 3 * time.Minute

	sockCacheFastTTL  = 15 * time.Second
	sockCacheSweepTTL = 30 * time.Second

	maxConsecutiveTransientLoopErrs = 16
	upstreamProbeConcurrency        = 4
)

var (
	errRelayTimeout = errors.New("relay idle/half-close timeout")
)

// Driver abstracts WinDivert initialization and handle creation for testability.
type Driver interface {
	Init() error
	Open(filter string, layer windivert.Layer, priority int16, flags uint64) (windivert.PacketHandle, error)
	CalcChecksums(pkt []byte, addr *windivert.Address, flags uint64) bool
}

type winDivertDriver struct{}

func (winDivertDriver) Init() error { return windivert.Init("") }
func (winDivertDriver) Open(filter string, layer windivert.Layer, priority int16, flags uint64) (windivert.PacketHandle, error) {
	return windivert.Open(filter, layer, priority, flags)
}
func (winDivertDriver) CalcChecksums(pkt []byte, addr *windivert.Address, flags uint64) bool {
	return windivert.CalcChecksums(pkt, addr, flags)
}

// ReadyInfo reports verified engine startup state once all packet loops are running.
type ReadyInfo struct {
	RedirectPort  uint16
	IPv6Supported bool
	IPv6Warning   string
	SysProxyError string
}

// HealthSnapshot exposes runtime engine diagnostics (send errors, IPv6 mode, unresolved owner counts, sysproxy state).
type HealthSnapshot struct {
	IPv6Supported        bool
	IPv6Warning          string
	SendErrors           int64
	LastSendError        string
	UnresolvedOwnerCount int64
	SysProxyGuardActive  bool
	SysProxySuppressed   int64
	SysProxyError        string
	SysProxyConflict     string
}

type sockCacheKey struct {
	Proto     uint8
	LocalIP   netip.Addr
	LocalPort uint16
}

type sockCacheVal struct {
	PID       uint32
	Timestamp time.Time
}

type udpLogKey struct {
	PID     uint32
	DstIP   netip.Addr
	DstPort uint16
}

type engineState struct {
	cfg    *config.Config
	dnsGen uint64
}

// Engine runs WinDivert SOCKET + NETWORK interception and the local transparent proxy relay.
type Engine struct {
	statePtr     atomic.Pointer[engineState]
	reloadMu     sync.Mutex
	redirectPort uint16
	selfPID      uint32
	driver       Driver
	listenFn     func(network, address string) (net.Listener, error)
	dialProbeFn  func(ctx context.Context, addr string, timeout time.Duration) error
	dohProbeFn   func(ctx context.Context, proxyCfg config.ProxyConfig, dohURL string, timeout time.Duration) (time.Duration, error)
	resolver     *proc.Resolver
	nat          *NATTable
	store        *telemetry.Store
	sysGuard     *sysproxy.Guard
	onReady      func(ReadyInfo)
	onStateChg   func()
	sockMu       sync.RWMutex
	sockCache    map[sockCacheKey]sockCacheVal
	udpLogMu     sync.Mutex
	udpLastLog   map[udpLogKey]time.Time
	missLogMu    sync.Mutex
	missLastLog  map[string]time.Time
	dnsSem       chan struct{}
	dnsCache     *DNSCache
	dnsFlight    *dnsFlightGroup
	dohPool      *DoHClientPool
	dohHealth    *dohEndpointHealth
	proxyPIDMu   sync.RWMutex
	proxyPIDs    map[uint32]struct{}

	netSendMu  sync.RWMutex
	netClosed  bool
	netHandle  windivert.PacketHandle
	sockHandle windivert.PacketHandle
	ln4        net.Listener
	ln6        net.Listener
	wg         sync.WaitGroup

	connMu      sync.Mutex
	stopping    bool
	activeConns map[net.Conn]struct{}

	healthMu         sync.RWMutex
	ipv6Supported    bool
	ipv6Warning      string
	lastSendErr      string
	lastSendLogAt    time.Time
	lastSysProxyStop sysproxy.StopResult
	sendErrors       atomic.Int64
	unresolvedOwners atomic.Int64

	fatalMu     sync.Mutex
	fatalErr    error
	runCancelFn context.CancelCauseFunc
}

func New(cfg *config.Config) *Engine {
	return NewWithStore(cfg, nil)
}

func NewWithStore(cfg *config.Config, store *telemetry.Store) *Engine {
	return NewWithCallbacks(cfg, store, nil)
}

func NewWithCallbacks(cfg *config.Config, store *telemetry.Store, onStateChange func()) *Engine {
	e := &Engine{
		redirectPort: cfg.RedirectPort,
		selfPID:      uint32(os.Getpid()),
		driver:       winDivertDriver{},
		listenFn:     net.Listen,
		dialProbeFn: func(ctx context.Context, addr string, timeout time.Duration) error {
			d := net.Dialer{Timeout: timeout}
			c, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			_ = c.Close()
			return nil
		},
		resolver:    proc.NewResolver(),
		nat:         NewNATTable(),
		store:       store,
		sysGuard:    sysproxy.NewGuard(onStateChange),
		onStateChg:  onStateChange,
		sockCache:   make(map[sockCacheKey]sockCacheVal, 512),
		udpLastLog:  make(map[udpLogKey]time.Time, 64),
		missLastLog: make(map[string]time.Time, 32),
		dnsSem:      make(chan struct{}, 128),
		dnsCache:    NewDNSCache(),
		dnsFlight:   newDNSFlightGroup(),
		dohPool:     NewDoHClientPool(),
		dohHealth:   newDoHEndpointHealth(),
		proxyPIDs:   make(map[uint32]struct{}, 4),
		activeConns: make(map[net.Conn]struct{}, 64),
	}
	e.statePtr.Store(&engineState{
		cfg:    cfg.Clone(),
		dnsGen: e.dnsCache.Generation(),
	})
	e.refreshLocalProxyPIDs(cfg)
	return e
}

// SetOnReady registers a callback invoked once listeners and WinDivert loops are actively running.
func (e *Engine) SetOnReady(fn func(ReadyInfo)) {
	e.onReady = fn
}

// ReloadConfig atomically swaps rules, proxies, SNI, QUIC, DNS, and system-proxy takeover settings while running.
func (e *Engine) ReloadConfig(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	e.connMu.Lock()
	if e.stopping {
		e.connMu.Unlock()
		return fmt.Errorf("engine is stopping")
	}
	e.connMu.Unlock()

	cloned := cfg.Clone()
	prev := e.currentState()
	nextGen := e.dnsCache.Generation() + 1
	if prev != nil && prev.dnsGen+1 > nextGen {
		nextGen = prev.dnsGen + 1
	}
	// Atomically pair the new config with the new DNS generation BEFORE clearing older cache entries,
	// so no concurrent reader can ever see the new config paired with the old DNS cache generation.
	e.statePtr.Store(&engineState{
		cfg:    cloned,
		dnsGen: nextGen,
	})
	e.dnsCache.ClearToGeneration(nextGen)
	e.refreshLocalProxyPIDs(cloned)
	e.dohPool.CloseAll()
	e.dohHealth.Clear()
	spErr := e.syncSystemProxy(cloned)
	log.Printf("[READY] Rules & proxies hot-reloaded (%d rules, %d proxies, default=%s, sysproxy_guard=%v, block_quic=%v, block_udp=%v, proxy_dns=%v, sys_dns=%s, unresolved=%s, dns_upstream=%s, doh_failover=%s)",
		len(cloned.Rules), len(cloned.Proxies), cloned.DefaultAction, cloned.DisableSystemProxy,
		cloned.ShouldBlockQUICForProxy(), cloned.ShouldBlockUDPForProxy(), cloned.ShouldProxyDNSForProxy(),
		cloned.EffectiveSystemDNSMode(), cloned.EffectiveUnresolvedOwnerPolicy(), cloned.DNSUpstream, cloned.EffectiveDoHFailoverPolicy())
	return spErr
}

func (e *Engine) syncSystemProxy(cfg *config.Config) error {
	if e.sysGuard == nil || cfg == nil {
		return nil
	}
	if cfg.DisableSystemProxy {
		if err := e.sysGuard.Start(cfg.ShouldRestoreSystemProxy()); err != nil {
			log.Printf("[WARN]  System proxy guard start failed: %v", err)
			return err
		}
		return nil
	}
	res := e.sysGuard.Stop()
	e.healthMu.Lock()
	e.lastSysProxyStop = res
	e.healthMu.Unlock()
	if res.Error != "" {
		return errors.New(res.Error)
	}
	return nil
}

func (e *Engine) SysProxyGuardActive() bool {
	return e.sysGuard != nil && e.sysGuard.IsActive()
}

func (e *Engine) SysProxySuppressedCount() int64 {
	if e.sysGuard == nil {
		return 0
	}
	return e.sysGuard.SuppressedCount()
}

func (e *Engine) LastSysProxyStopResult() sysproxy.StopResult {
	e.healthMu.RLock()
	defer e.healthMu.RUnlock()
	return e.lastSysProxyStop
}

func (e *Engine) Health() HealthSnapshot {
	e.healthMu.RLock()
	snap := HealthSnapshot{
		IPv6Supported:        e.ipv6Supported,
		IPv6Warning:          e.ipv6Warning,
		SendErrors:           e.sendErrors.Load(),
		LastSendError:        e.lastSendErr,
		UnresolvedOwnerCount: e.unresolvedOwners.Load(),
	}
	e.healthMu.RUnlock()
	if e.sysGuard != nil {
		snap.SysProxyGuardActive = e.sysGuard.IsActive()
		snap.SysProxySuppressed = e.sysGuard.SuppressedCount()
		snap.SysProxyError = e.sysGuard.LastError()
		snap.SysProxyConflict = e.sysGuard.LastConflict()
	}
	return snap
}

func (e *Engine) currentState() *engineState {
	return e.statePtr.Load()
}

func (e *Engine) currentConfig() *config.Config {
	st := e.statePtr.Load()
	if st == nil {
		return nil
	}
	return st.cfg
}

func (e *Engine) currentDoHFailoverPolicy() string {
	cfg := e.currentConfig()
	if cfg == nil {
		return DoHFailoverSameProvider
	}
	return cfg.EffectiveDoHFailoverPolicy()
}

func extractLocalProxyPorts(cfg *config.Config) []uint16 {
	if cfg == nil || len(cfg.Proxies) == 0 {
		return nil
	}
	seen := make(map[uint16]struct{}, len(cfg.Proxies))
	var ports []uint16
	for _, p := range cfg.Proxies {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(p.Address))
		if err != nil {
			continue
		}
		h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
		isLoopback := h == "localhost"
		if !isLoopback {
			if addr, err := netip.ParseAddr(h); err == nil && addr.IsLoopback() {
				isLoopback = true
			}
		}
		if !isLoopback {
			continue
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || portNum == 0 {
			continue
		}
		pt := uint16(portNum)
		if _, ok := seen[pt]; !ok {
			seen[pt] = struct{}{}
			ports = append(ports, pt)
		}
	}
	return ports
}

func (e *Engine) refreshLocalProxyPIDs(cfg *config.Config) {
	ports := extractLocalProxyPorts(cfg)
	next := make(map[uint32]struct{}, len(ports))
	for _, pt := range ports {
		for _, pid := range proc.LookupTCPListenerPIDs(pt) {
			if pid != 0 && pid != e.selfPID {
				next[pid] = struct{}{}
			}
		}
	}
	e.proxyPIDMu.Lock()
	e.proxyPIDs = next
	e.proxyPIDMu.Unlock()
}

func (e *Engine) isLocalProxyPID(pid uint32) bool {
	if pid == 0 {
		return false
	}
	e.proxyPIDMu.RLock()
	_, ok := e.proxyPIDs[pid]
	e.proxyPIDMu.RUnlock()
	return ok
}

// isKernelSystemDefaultBypass protects Windows kernel-mode sockets (PID 4 / System, such as
// kernel VPN/proxy UDP tunnels and NDIS/WFP drivers) from being broken when Whitelist Mode
// sets Default=proxy + block_udp_for_proxy. Explicit non-Default rules for "System" are still honored.
func isKernelSystemDefaultBypass(pid uint32, match config.MatchResult) bool {
	return pid == 4 && match.RuleName == "Default" && match.Action == config.ActionProxy
}

func (e *Engine) reportFatal(err error) {
	if err == nil {
		return
	}
	e.fatalMu.Lock()
	if e.fatalErr == nil {
		e.fatalErr = err
		cancel := e.runCancelFn
		e.fatalMu.Unlock()
		log.Printf("[ERROR] Fatal engine loop error, triggering automatic shutdown: %v", err)
		if cancel != nil {
			cancel(err)
		}
		if e.onStateChg != nil {
			go e.onStateChg()
		}
		return
	}
	e.fatalMu.Unlock()
}

func (e *Engine) getFatalErr() error {
	e.fatalMu.Lock()
	defer e.fatalMu.Unlock()
	return e.fatalErr
}

func (e *Engine) startupAborted(runCtx context.Context) (bool, error) {
	if fErr := e.getFatalErr(); fErr != nil {
		return true, fErr
	}
	if runCtx.Err() != nil {
		return true, nil
	}
	return false, nil
}

const (
	// WinDivert NETWORK-layer sub-filters excluding interface-scoped traffic (DHCP/DHCPv6,
	// broadcast, multicast, link-local, unspecified addresses, and LAN discovery protocols).
	// On WINDIVERT_LAYER_NETWORK, WinDivertSend ignores Network.IfIdx for outbound packets
	// (WFP FwpsInjectNetworkSendAsync), so capturing and re-injecting these packets strips
	// their adapter binding and breaks multi-homed DHCP leases (e.g. VMware VMnet) and LAN
	// discovery.
	winDivertIPv4Filter = "ip and ip.SrcAddr != 0.0.0.0 and ip.DstAddr != 0.0.0.0 and ip.DstAddr < 224.0.0.0 and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)"
	winDivertIPv6Filter = "ipv6 and ipv6.SrcAddr != :: and ipv6.DstAddr != :: and ipv6.SrcAddr < fe80:: and ipv6.DstAddr < fe80::"
	winDivertL4Filter   = "(tcp or (udp and udp.DstPort != 67 and udp.DstPort != 68 and udp.SrcPort != 67 and udp.SrcPort != 68 and udp.DstPort != 137 and udp.DstPort != 138 and udp.DstPort != 546 and udp.DstPort != 547 and udp.SrcPort != 546 and udp.SrcPort != 547 and udp.DstPort != 1900 and udp.DstPort != 5353 and udp.DstPort != 5355))"
)

// buildNetworkFilter constructs the WinDivert NETWORK-layer filter expression.
func buildNetworkFilter(ipv6Supported bool) string {
	if !ipv6Supported {
		return "outbound and !loopback and " + winDivertIPv4Filter + " and " + winDivertL4Filter
	}
	return "outbound and !loopback and ((" + winDivertIPv4Filter + ") or (" + winDivertIPv6Filter + ")) and " + winDivertL4Filter
}

// Run starts listeners first, opens WinDivert handles last and immediately begins draining packets,
// activates optional system proxy guard only after packet loops are live, and performs deduplicated
// async upstream reachability probes bound to ctx.
func (e *Engine) Run(ctx context.Context) error {
	if err := e.driver.Init(); err != nil {
		return err
	}

	cfg := e.currentConfig()
	e.redirectPort = cfg.RedirectPort
	e.refreshLocalProxyPIDs(cfg)

	runCtx, runCancel := context.WithCancelCause(ctx)
	e.fatalMu.Lock()
	e.fatalErr = nil
	e.runCancelFn = runCancel
	e.fatalMu.Unlock()
	defer runCancel(nil)

	// Step 1: Bind local transparent redirect listeners BEFORE opening any WinDivert handle.
	addrStr := fmt.Sprintf("0.0.0.0:%d", e.redirectPort)
	ln4, err := e.listenFn("tcp4", addrStr)
	if err != nil {
		return fmt.Errorf("listen tcp4 %s: %w", addrStr, err)
	}
	e.ln4 = ln4
	if ta, ok := ln4.Addr().(*net.TCPAddr); ok && e.redirectPort == 0 {
		e.redirectPort = uint16(ta.Port)
	}

	addr6Str := fmt.Sprintf("[::]:%d", e.redirectPort)
	ln6, err6 := e.listenFn("tcp6", addr6Str)
	ipv6Supported := err6 == nil
	ipv6Warn := ""
	if err6 != nil {
		if cfg.StrictDualStack {
			_ = ln4.Close()
			e.ln4 = nil
			return fmt.Errorf("listen tcp6 %s failed in strict dual-stack mode: %w", addr6Str, err6)
		}
		ipv6Warn = fmt.Sprintf("IPv6 listener %s unavailable (%v); narrowed WinDivert filter to IPv4-only", addr6Str, err6)
		log.Printf("[WARN]  %s", ipv6Warn)
	} else {
		e.ln6 = ln6
	}
	netFilter := buildNetworkFilter(ipv6Supported)
	e.healthMu.Lock()
	e.ipv6Supported = ipv6Supported
	e.ipv6Warning = ipv6Warn
	e.healthMu.Unlock()

	// Step 2: Launch accept loops and sweeper before packet interception begins.
	e.wg.Add(1)
	go e.runAcceptLoop(runCtx, ln4, "tcp4")
	if ln6 != nil {
		e.wg.Add(1)
		go e.runAcceptLoop(runCtx, ln6, "tcp6")
	}

	e.wg.Add(1)
	go e.runSweeper(runCtx)

	// Step 3: Open WinDivert SOCKET sniff layer and immediately start draining socket events.
	sockH, err := e.driver.Open("tcp or udp", windivert.LayerSocket, 0, windivert.FlagSniff|windivert.FlagRecvOnly)
	if err != nil {
		runCancel(err)
		e.shutdown()
		e.wg.Wait()
		return fmt.Errorf("open WinDivert SOCKET layer: %w", err)
	}
	e.sockHandle = sockH
	sockReady := make(chan struct{})
	e.wg.Add(1)
	go e.runSocketLoop(runCtx, sockReady)
	<-sockReady

	if aborted, abortErr := e.startupAborted(runCtx); aborted {
		runCancel(abortErr)
		e.shutdown()
		e.wg.Wait()
		return abortErr
	}

	// Step 4: Open WinDivert NETWORK layer LAST and IMMEDIATELY start runNetworkLoop
	// so outbound traffic is drained with zero startup blocking.
	netH, err := e.driver.Open(netFilter, windivert.LayerNetwork, 0, 0)
	if err != nil {
		runCancel(err)
		e.shutdown()
		e.wg.Wait()
		return fmt.Errorf("open WinDivert NETWORK layer: %w", err)
	}
	_ = netH.SetParam(windivert.ParamQueueLength, 16384)
	_ = netH.SetParam(windivert.ParamQueueSize, 33554432)
	e.netSendMu.Lock()
	e.netHandle = netH
	e.netClosed = false
	e.netSendMu.Unlock()

	if aborted, abortErr := e.startupAborted(runCtx); aborted {
		runCancel(abortErr)
		e.shutdown()
		e.wg.Wait()
		return abortErr
	}

	netReady := make(chan struct{})
	e.wg.Add(1)
	go e.runNetworkLoop(runCtx, netReady)
	<-netReady

	if aborted, abortErr := e.startupAborted(runCtx); aborted {
		runCancel(abortErr)
		e.shutdown()
		e.wg.Wait()
		return abortErr
	}

	// Step 5: Packet loops are now live; activate optional system proxy guard (always stop/restore on exit).
	spErr := e.syncSystemProxy(cfg)
	defer func() {
		res := e.sysGuard.Stop()
		e.healthMu.Lock()
		e.lastSysProxyStop = res
		e.healthMu.Unlock()
	}()

	if aborted, abortErr := e.startupAborted(runCtx); aborted {
		runCancel(abortErr)
		e.shutdown()
		e.wg.Wait()
		return abortErr
	}

	spErrMsg := ""
	if spErr != nil {
		spErrMsg = spErr.Error()
	}
	if e.onReady != nil {
		e.onReady(ReadyInfo{
			RedirectPort:  e.redirectPort,
			IPv6Supported: ipv6Supported,
			IPv6Warning:   ipv6Warn,
			SysProxyError: spErrMsg,
		})
	}

	log.Printf("[READY] Mini-Proxifier active | redirect_port=%d | ipv6=%v | bypass_private=%v | sniff_sni=%v | sysproxy_guard=%v | block_quic=%v | block_udp=%v | proxy_dns=%v | sys_dns=%s | unresolved=%s | dns_upstream=%s",
		e.redirectPort, ipv6Supported, cfg.BypassPrivateIPs, cfg.SniffSNI, cfg.DisableSystemProxy,
		cfg.ShouldBlockQUICForProxy(), cfg.ShouldBlockUDPForProxy(), cfg.ShouldProxyDNSForProxy(),
		cfg.EffectiveSystemDNSMode(), cfg.EffectiveUnresolvedOwnerPolicy(), cfg.DNSUpstream)
	for _, r := range cfg.Rules {
		if !r.IsEnabled() {
			continue
		}
		target := string(r.Action)
		if r.Action == config.ActionProxy {
			p := cfg.Proxies[r.Proxy]
			target = fmt.Sprintf("proxy:%s (%s)", r.Proxy, p.Address)
		}
		log.Printf("[RULE]  %-18s processes=%v -> %s", r.Name, r.Processes, target)
	}
	log.Printf("[RULE]  %-18s -> %s", "Default", cfg.DefaultAction)

	// Step 6: Run deduplicated, bounded-concurrency, ctx-cancellable upstream reachability probes asynchronously.
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.probeUpstreamsAsync(runCtx, cfg)
	}()

	<-runCtx.Done()
	log.Printf("[STOP]  Shutting down WinDivert handles and listeners...")
	e.shutdown()
	e.wg.Wait()

	if fErr := e.getFatalErr(); fErr != nil {
		return fErr
	}
	return nil
}

func (e *Engine) probeUpstreamsAsync(ctx context.Context, cfg *config.Config) {
	if cfg == nil || e.dialProbeFn == nil {
		return
	}
	type probeTarget struct {
		name     string
		addr     string
		proxyCfg config.ProxyConfig
		checkDoH bool
	}
	targets := make([]probeTarget, 0, len(cfg.Proxies))
	idxByIdentity := make(map[string]int, len(cfg.Proxies))
	addTarget := func(name string, checkDoH bool) {
		p, ok := cfg.Proxies[name]
		if !ok || p.Address == "" {
			return
		}
		identity := dohPoolKey(p)
		if idx, dup := idxByIdentity[identity]; dup {
			if checkDoH {
				targets[idx].checkDoH = true
			}
			return
		}
		idxByIdentity[identity] = len(targets)
		targets = append(targets, probeTarget{name: name, addr: p.Address, proxyCfg: p, checkDoH: checkDoH})
	}
	proxyDNSEnabled := cfg.IsDoHUpstream() && cfg.ShouldProxyDNSForProxy()
	sysDNSEnabled := cfg.IsDoHUpstream() && cfg.EffectiveSystemDNSMode() != config.SystemDNSOff
	for _, r := range cfg.Rules {
		if r.IsEnabled() && r.Action == config.ActionProxy {
			addTarget(r.Proxy, proxyDNSEnabled)
		}
	}
	if cfg.DefaultAction == config.ActionProxy && cfg.DefaultProxy != "" {
		addTarget(cfg.DefaultProxy, proxyDNSEnabled)
	}
	if sysDNSEnabled {
		if pKey, _ := cfg.ResolveSystemDNSProxy(); pKey != "" {
			addTarget(pKey, true)
		}
	}
	if len(targets) == 0 {
		return
	}

	dohURL := cfg.EffectiveDoHURL()
	failoverPolicy := cfg.EffectiveDoHFailoverPolicy()
	sem := make(chan struct{}, upstreamProbeConcurrency)
	var pwg sync.WaitGroup
	for _, t := range targets {
		select {
		case <-ctx.Done():
			pwg.Wait()
			return
		case sem <- struct{}{}:
		}
		pwg.Add(1)
		go func(pt probeTarget) {
			defer pwg.Done()
			defer func() { <-sem }()
			if err := e.dialProbeFn(ctx, pt.addr, 800*time.Millisecond); err != nil {
				if ctx.Err() == nil {
					log.Printf("[WARN]  Upstream proxy %q (%s) is NOT reachable right now (%v)! Make sure your proxy client is running in non-TUN local port mode.",
						pt.name, pt.addr, err)
				}
				return
			}
			if !pt.checkDoH || ctx.Err() != nil {
				return
			}
			var (
				outcome DoHQueryOutcome
				err     error
			)
			if e.dohProbeFn != nil {
				rtt, pErr := e.dohProbeFn(ctx, pt.proxyCfg, dohURL, 6*time.Second)
				err = pErr
				outcome = DoHQueryOutcome{
					PrimaryHost:   dohHostOf(dohURL),
					PrimaryOK:     pErr == nil,
					ActualHost:    dohHostOf(dohURL),
					ActualURL:     dohURL,
					TotalDuration: rtt,
				}
				if pErr != nil {
					outcome.PrimaryErr = pErr.Error()
				}
			} else {
				_, _, outcome, err = e.queryDoHWithRecoveryOutcome(ctx, pt.proxyCfg, dohURL, failoverPolicy, buildDoHProbeQuery(), 6*time.Second)
			}
			if ctx.Err() != nil {
				return
			}
			log.Print(FormatDoHProbeReport(pt.name, pt.addr, outcome, err))
		}(t)
	}
	pwg.Wait()
}

func (e *Engine) closeListeners() {
	if e.ln4 != nil {
		_ = e.ln4.Close()
	}
	if e.ln6 != nil {
		_ = e.ln6.Close()
	}
}

func (e *Engine) trackConn(c net.Conn) bool {
	e.connMu.Lock()
	if e.stopping {
		e.connMu.Unlock()
		_ = c.Close()
		return false
	}
	e.activeConns[c] = struct{}{}
	e.connMu.Unlock()
	return true
}

func (e *Engine) untrackConn(c net.Conn) {
	e.connMu.Lock()
	delete(e.activeConns, c)
	e.connMu.Unlock()
}

func (e *Engine) closeAllActiveConns() int {
	e.connMu.Lock()
	e.stopping = true
	conns := make([]net.Conn, 0, len(e.activeConns))
	for c := range e.activeConns {
		conns = append(conns, c)
	}
	clear(e.activeConns)
	e.connMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	return len(conns)
}

func (e *Engine) sendNetPacket(pkt []byte, addr *windivert.Address) {
	e.netSendMu.RLock()
	closed := e.netClosed
	nh := e.netHandle
	if !closed && nh != nil {
		_, err := nh.Send(pkt, addr)
		e.netSendMu.RUnlock()
		if err != nil {
			e.recordSendError(err)
		}
		return
	}
	e.netSendMu.RUnlock()
}

func (e *Engine) recordSendError(err error) {
	e.netSendMu.RLock()
	closed := e.netClosed
	e.netSendMu.RUnlock()
	if closed {
		return
	}
	count := e.sendErrors.Add(1)
	now := time.Now()
	shouldLog := false
	e.healthMu.Lock()
	e.lastSendErr = err.Error()
	if now.Sub(e.lastSendLogAt) >= 5*time.Second {
		e.lastSendLogAt = now
		shouldLog = true
	}
	e.healthMu.Unlock()
	if shouldLog {
		log.Printf("[WARN]  WinDivertSend failed (total=%d): %v", count, err)
	}
}

func (e *Engine) shutdown() {
	e.closeListeners()
	e.netSendMu.Lock()
	e.netClosed = true
	nh := e.netHandle
	e.netSendMu.Unlock()
	if nh != nil {
		_ = nh.Shutdown(windivert.ShutdownBoth)
		_ = nh.Close()
	}
	if e.sockHandle != nil {
		_ = e.sockHandle.Shutdown(windivert.ShutdownBoth)
		_ = e.sockHandle.Close()
	}
	if closed := e.closeAllActiveConns(); closed > 0 {
		log.Printf("[STOP]  Closed %d active relayed sockets for clean shutdown.", closed)
	}
	e.dohPool.CloseAll()
	e.dohHealth.Clear()
}

func isTransientWinDivertErr(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case 122, // ERROR_INSUFFICIENT_BUFFER
			997,  // ERROR_IO_PENDING
			1450: // ERROR_NO_SYSTEM_RESOURCES
			return true
		}
	}
	return false
}

func (e *Engine) runSocketLoop(ctx context.Context, readyCh chan<- struct{}) {
	defer e.wg.Done()
	close(readyCh)

	var addr windivert.Address
	transient := 0
	for {
		_, err := e.sockHandle.Recv(nil, &addr)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isTransientWinDivertErr(err) && transient < maxConsecutiveTransientLoopErrs {
				transient++
				time.Sleep(10 * time.Millisecond)
				continue
			}
			e.reportFatal(fmt.Errorf("WinDivert SOCKET recv loop failed: %w", err))
			return
		}
		transient = 0

		ev := addr.Event()
		if ev != windivert.EventSocketConnect && ev != windivert.EventSocketBind && ev != windivert.EventSocketClose {
			continue
		}
		sd := addr.Socket()
		if sd.Protocol != ipProtoTCP && sd.Protocol != ipProtoUDP {
			continue
		}
		localIP := addr.SocketLocalIP().Unmap()
		key := sockCacheKey{Proto: sd.Protocol, LocalIP: localIP, LocalPort: sd.LocalPort}
		if ev == windivert.EventSocketClose {
			e.sockMu.Lock()
			delete(e.sockCache, key)
			e.sockMu.Unlock()
		} else {
			e.sockMu.Lock()
			e.sockCache[key] = sockCacheVal{PID: sd.ProcessID, Timestamp: time.Now()}
			e.sockMu.Unlock()
		}
	}
}

func (e *Engine) lookupPID(proto uint8, isV6 bool, localIP netip.Addr, localPort uint16) (uint32, bool) {
	ip := localIP.Unmap()
	e.sockMu.RLock()
	val, ok := e.sockCache[sockCacheKey{Proto: proto, LocalIP: ip, LocalPort: localPort}]
	if !ok {
		var unspec netip.Addr
		if isV6 {
			unspec = netip.IPv6Unspecified()
		} else {
			unspec = netip.AddrFrom4([4]byte{})
		}
		val, ok = e.sockCache[sockCacheKey{Proto: proto, LocalIP: unspec, LocalPort: localPort}]
	}
	if !ok && !isV6 && proto == ipProtoUDP {
		// Dual-stack IPv6 UDP sockets (bound to [::]:port with IPV6_V6ONLY=0) send IPv4 packets.
		val, ok = e.sockCache[sockCacheKey{Proto: proto, LocalIP: netip.IPv6Unspecified(), LocalPort: localPort}]
	}
	e.sockMu.RUnlock()
	if ok && time.Since(val.Timestamp) < sockCacheFastTTL {
		return val.PID, true
	}

	var (
		pid   uint32
		found bool
	)
	if proto == ipProtoUDP {
		pid, found = proc.LookupUDPOwnerPID(isV6, ip, localPort)
		if !found && !isV6 {
			pid, found = proc.LookupUDPOwnerPID(true, netip.IPv6Unspecified(), localPort)
		}
	} else {
		pid, found = proc.LookupTCPOwnerPID(isV6, ip, localPort)
	}
	if found {
		e.sockMu.Lock()
		e.sockCache[sockCacheKey{Proto: proto, LocalIP: ip, LocalPort: localPort}] = sockCacheVal{
			PID:       pid,
			Timestamp: time.Now(),
		}
		e.sockMu.Unlock()
		return pid, true
	}
	return 0, false
}

func (e *Engine) shouldLogUDPDrop(pid uint32, dstIP netip.Addr, dstPort uint16) bool {
	key := udpLogKey{PID: pid, DstIP: dstIP, DstPort: dstPort}
	now := time.Now()
	e.udpLogMu.Lock()
	defer e.udpLogMu.Unlock()
	if last, ok := e.udpLastLog[key]; ok && now.Sub(last) < 10*time.Second {
		return false
	}
	e.udpLastLog[key] = now
	return true
}

func (e *Engine) warnUnresolvedOwner(protoLabel string, dstIP netip.Addr, dstPort uint16, pid uint32, found bool, policy string) {
	if !found {
		e.unresolvedOwners.Add(1)
	}
	key := fmt.Sprintf("%s:%s:%d:%d", protoLabel, dstIP.String(), dstPort, pid)
	now := time.Now()
	e.missLogMu.Lock()
	if last, ok := e.missLastLog[key]; ok && now.Sub(last) < 15*time.Second {
		e.missLogMu.Unlock()
		return
	}
	e.missLastLog[key] = now
	e.missLogMu.Unlock()

	if !found {
		log.Printf("[WARN]  Unresolved %s socket owner -> %s:%d (policy=%s)", protoLabel, dstIP.String(), dstPort, policy)
	} else {
		log.Printf("[WARN]  Unresolved process image for PID %d on %s -> %s:%d (matched via Default)", pid, protoLabel, dstIP.String(), dstPort)
	}
}

// decideSystemDNS is the single shared routing decision for Windows Dnscache (svchost.exe)
// used by BOTH UDP:53 and TCP:53 paths so a domain gets the exact same route on both transports.
func decideSystemDNS(cfg *config.Config, qname string) (useProxy bool, ruleName, proxyKey string, proxyCfg *config.ProxyConfig) {
	if cfg == nil {
		return false, "", "", nil
	}
	sysMode := cfg.EffectiveSystemDNSMode()
	if sysMode == config.SystemDNSOff {
		return false, "", "", nil
	}
	if sysMode == config.SystemDNSSplit && cfg.ShouldDirectSystemDNS(qname) {
		return false, "", "", nil
	}
	pKey, pCfg := cfg.ResolveSystemDNSProxy()
	if pCfg == nil {
		return false, "", "", nil
	}
	return true, "SystemDNS(" + sysMode + ")", pKey, pCfg
}

type udpActionKind uint8

const (
	udpActionDirect udpActionKind = iota
	udpActionBlock
	udpActionProxyDNS
	udpActionDropSilent
)

type udpDecision struct {
	Kind        udpActionKind
	Match       config.MatchResult
	ProtoTag    string
	BlockReason string
}

// isBypassedLocalUDP reports whether a UDP packet belongs to interface-scoped LAN control,
// DHCP/DHCPv6, broadcast, multicast, link-local, or unspecified traffic that must never be
// dropped or hijacked (defense-in-depth mirror of the WinDivert kernel filter).
func isBypassedLocalUDP(uinfo UDPPacketInfo) bool {
	return IsLocalControlUDPPort(uinfo.DstPort) ||
		IsDHCPUDPPort(uinfo.SrcPort) ||
		uinfo.SrcIP.IsUnspecified() ||
		uinfo.DstIP.IsMulticast() ||
		uinfo.DstIP.IsLinkLocalUnicast() ||
		uinfo.DstIP.IsLinkLocalMulticast() ||
		uinfo.DstIP.IsUnspecified() ||
		uinfo.DstIP == ipv4Broadcast
}

// decideUDP evaluates outbound UDP routing with strict precedence:
// 1. Explicit LAN control/broadcast/multicast/link-local allowlist.
// 2. Self / local upstream proxy loop protection.
// 3. Unresolved PID policy (explicit direct or block, never silently overriding user policy).
// 4. Explicit rule evaluation FIRST so ActionBlock always wins regardless of proxy-UDP switches.
// 5. Proxy-only compatibility switches (proxy_dns_for_proxy, block_quic_for_proxy, block_udp_for_proxy).
func decideUDP(
	cfg *config.Config,
	uinfo UDPPacketInfo,
	ownerFound bool,
	pid uint32,
	isSelfOrLocalProxy bool,
	pinfo proc.Info,
	qmeta *DNSQueryMeta,
) udpDecision {
	// Never interfere with LAN discovery / DHCP / broadcast / multicast / link-local UDP traffic.
	if isBypassedLocalUDP(uinfo) {
		return udpDecision{Kind: udpActionDirect}
	}

	if !ownerFound {
		if cfg.EffectiveUnresolvedOwnerPolicy() == config.UnresolvedOwnerBlock {
			protoTag := "UDP"
			if uinfo.DstPort == 53 {
				protoTag = "DNS/UDP"
			} else if uinfo.DstPort == 443 {
				protoTag = "QUIC/UDP"
			}
			return udpDecision{
				Kind:        udpActionBlock,
				Match:       config.MatchResult{RuleName: "UnresolvedOwner", Action: config.ActionBlock},
				ProtoTag:    protoTag,
				BlockReason: "unresolved process owner blocked by policy",
			}
		}
		return udpDecision{Kind: udpActionDirect}
	}

	if isSelfOrLocalProxy {
		return udpDecision{Kind: udpActionDirect}
	}

	match := cfg.Match(pinfo.Name, pinfo.Path, uinfo.DstPort)
	if isKernelSystemDefaultBypass(pid, match) {
		return udpDecision{Kind: udpActionDirect}
	}

	// Explicit ActionBlock ALWAYS takes effect regardless of proxy compatibility switches.
	if match.Action == config.ActionBlock {
		protoTag := "UDP"
		reason := "UDP blocked by rule"
		if uinfo.DstPort == 53 {
			protoTag = "DNS/UDP"
			reason = "DNS/UDP blocked by rule"
		} else if uinfo.DstPort == 443 {
			protoTag = "QUIC/UDP"
			reason = "QUIC/UDP blocked by rule"
		}
		return udpDecision{
			Kind:        udpActionBlock,
			Match:       match,
			ProtoTag:    protoTag,
			BlockReason: reason,
		}
	}

	// Branch 1: Outbound UDP:53 (DNS).
	if uinfo.DstPort == 53 {
		// Windows Dnscache (svchost.exe) shared DNS handling when opted in.
		if strings.EqualFold(pinfo.Name, "svchost.exe") && (match.RuleName == "Default" || match.Action == config.ActionDirect) {
			if qmeta != nil {
				if useProxy, rName, pKey, pCfg := decideSystemDNS(cfg, qmeta.QName); useProxy {
					return udpDecision{
						Kind: udpActionProxyDNS,
						Match: config.MatchResult{
							RuleName: rName,
							Action:   config.ActionProxy,
							ProxyKey: pKey,
							Proxy:    pCfg,
						},
					}
				}
			}
			return udpDecision{Kind: udpActionDirect}
		}

		if match.Action == config.ActionProxy && cfg.ShouldProxyDNSForProxy() && match.Proxy != nil {
			if qmeta != nil {
				return udpDecision{Kind: udpActionProxyDNS, Match: match}
			}
			// Drop malformed DNS packets from proxied processes rather than leaking them direct.
			return udpDecision{Kind: udpActionDropSilent, Match: match}
		}
		return udpDecision{Kind: udpActionDirect, Match: match}
	}

	// Branch 2: Non-DNS outbound UDP for proxied processes.
	if match.Action == config.ActionProxy {
		if cfg.BypassPrivateIPs && IsPrivateOrSpecial(uinfo.DstIP) {
			return udpDecision{Kind: udpActionDirect, Match: match}
		}
		if uinfo.DstPort == 443 && (cfg.ShouldBlockQUICForProxy() || cfg.ShouldBlockUDPForProxy()) {
			return udpDecision{
				Kind:        udpActionBlock,
				Match:       match,
				ProtoTag:    "QUIC/UDP",
				BlockReason: "QUIC/UDP dropped -> TCP fallback",
			}
		}
		if uinfo.DstPort != 443 && cfg.ShouldBlockUDPForProxy() {
			return udpDecision{
				Kind:        udpActionBlock,
				Match:       match,
				ProtoTag:    "UDP/WebRTC",
				BlockReason: "UDP dropped -> anti-WebRTC leak",
			}
		}
	}

	return udpDecision{Kind: udpActionDirect, Match: match}
}

type tcpDecision struct {
	Action      config.Action
	Match       config.MatchResult
	IsSystemDNS bool
}

// decideTCP evaluates a new outbound TCP SYN packet cleanly for both engine runtime and unit tests.
func decideTCP(
	cfg *config.Config,
	info PacketInfo,
	ownerFound bool,
	pid uint32,
	isSelfOrLocalProxy bool,
	pinfo proc.Info,
) tcpDecision {
	if !ownerFound {
		if cfg.EffectiveUnresolvedOwnerPolicy() == config.UnresolvedOwnerBlock {
			if cfg.BypassPrivateIPs && IsPrivateOrSpecial(info.DstIP) {
				return tcpDecision{Action: config.ActionDirect}
			}
			return tcpDecision{
				Action: config.ActionBlock,
				Match:  config.MatchResult{RuleName: "UnresolvedOwner", Action: config.ActionBlock},
			}
		}
		return tcpDecision{Action: config.ActionDirect}
	}

	if isSelfOrLocalProxy {
		return tcpDecision{Action: config.ActionDirect}
	}

	match := cfg.Match(pinfo.Name, pinfo.Path, info.DstPort)
	if isKernelSystemDefaultBypass(pid, match) {
		match = config.MatchResult{RuleName: "SystemKernelGuard", Action: config.ActionDirect}
	}

	// Explicit ActionBlock always wins (even on private/non-loopback targets).
	if match.Action == config.ActionBlock {
		return tcpDecision{Action: config.ActionBlock, Match: match}
	}

	// Windows Dnscache (svchost.exe) TCP:53 fallback queries when system_dns_mode != off:
	// redirect to local TCP:53 dispatcher which inspects EVERY DNS query individually via decideSystemDNS
	// so private/direct domains stay local and external domains go over proxy.
	if info.DstPort == 53 && strings.EqualFold(pinfo.Name, "svchost.exe") &&
		(match.RuleName == "Default" || match.Action == config.ActionDirect) {
		if cfg.EffectiveSystemDNSMode() != config.SystemDNSOff {
			if pKey, pCfg := cfg.ResolveSystemDNSProxy(); pCfg != nil {
				return tcpDecision{
					Action:      config.ActionProxy,
					IsSystemDNS: true,
					Match: config.MatchResult{
						RuleName: "SystemDNS(" + cfg.EffectiveSystemDNSMode() + ")",
						Action:   config.ActionProxy,
						ProxyKey: pKey,
						Proxy:    pCfg,
					},
				}
			}
		}
		return tcpDecision{Action: config.ActionDirect, Match: match}
	}

	if match.Action == config.ActionProxy {
		dnsInterceptEnabled := info.DstPort == 53 && cfg.ShouldProxyDNSForProxy()
		if cfg.BypassPrivateIPs && IsPrivateOrSpecial(info.DstIP) && !dnsInterceptEnabled {
			return tcpDecision{Action: config.ActionDirect, Match: match}
		}
		if match.Proxy == nil {
			return tcpDecision{Action: config.ActionDirect, Match: match}
		}
		return tcpDecision{Action: config.ActionProxy, Match: match}
	}

	return tcpDecision{Action: config.ActionDirect, Match: match}
}

func (e *Engine) handleUDP(ctx context.Context, pkt []byte, uinfo UDPPacketInfo, addr *windivert.Address) {
	// Fast path: LAN control / broadcast / multicast / link-local.
	if isBypassedLocalUDP(uinfo) {
		e.sendNetPacket(pkt, addr)
		return
	}

	// Atomically load (config, dnsGen) together so ReloadConfig can never pair a new
	// config snapshot with an old DNS cache generation (or vice versa).
	st := e.currentState()
	cfg := st.cfg
	cacheGen := st.dnsGen
	pid, found := e.lookupPID(ipProtoUDP, uinfo.IsIPv6, uinfo.SrcIP, uinfo.SrcPort)
	var pinfo proc.Info
	isSelfOrProxy := false
	if !found {
		label := "UDP"
		if uinfo.DstPort == 53 {
			label = "UDP/DNS"
		}
		e.warnUnresolvedOwner(label, uinfo.DstIP, uinfo.DstPort, 0, false, cfg.EffectiveUnresolvedOwnerPolicy())
	} else {
		isSelfOrProxy = pid == e.selfPID || e.isLocalProxyPID(pid)
		if !isSelfOrProxy {
			pinfo = e.resolver.Lookup(pid)
			if pinfo.Name == "" {
				e.warnUnresolvedOwner("UDP", uinfo.DstIP, uinfo.DstPort, pid, true, cfg.EffectiveUnresolvedOwnerPolicy())
			}
		}
	}

	var qmetaPtr *DNSQueryMeta
	var rawDNS []byte
	if uinfo.DstPort == 53 && uinfo.PayloadLen >= 12 && uinfo.PayloadOff+uinfo.PayloadLen <= len(pkt) {
		rawDNS = pkt[uinfo.PayloadOff : uinfo.PayloadOff+uinfo.PayloadLen]
		if meta, ok := ParseDNSQueryMeta(rawDNS); ok {
			qmetaPtr = &meta
		}
	}

	dec := decideUDP(cfg, uinfo, found, pid, isSelfOrProxy, pinfo, qmetaPtr)
	switch dec.Kind {
	case udpActionDirect:
		e.sendNetPacket(pkt, addr)
		return

	case udpActionDropSilent:
		return

	case udpActionBlock:
		if e.shouldLogUDPDrop(pid, uinfo.DstIP, uinfo.DstPort) {
			if e.store != nil {
				e.store.RecordEvent(telemetry.ConnRecord{
					PID:        pid,
					ProcName:   pinfo.Name,
					ProcPath:   pinfo.Path,
					TargetHost: uinfo.DstIP.String(),
					TargetIP:   uinfo.DstIP.String(),
					TargetPort: uinfo.DstPort,
					Protocol:   dec.ProtoTag,
					RuleName:   dec.Match.RuleName,
					Action:     "block",
				})
			}
			log.Printf("[BLOCK]  %-22s (PID %-5d) -> %s:%d [%s] [%s]",
				pinfo.Name, pid, uinfo.DstIP.String(), uinfo.DstPort, dec.BlockReason, dec.Match.RuleName)
		}
		return

	case udpActionProxyDNS:
		queryCopy := make([]byte, len(rawDNS))
		copy(queryCopy, rawDNS)
		addrCopy := *addr
		e.spawnProxyDNS(ctx, cfg, cacheGen, uinfo, queryCopy, *qmetaPtr, addrCopy, pid, pinfo, dec.Match)
		return
	}
}

func (e *Engine) injectUDPDNSReply(uinfo UDPPacketInfo, origAddr windivert.Address, payload []byte) error {
	replyPkt, err := BuildUDPReplyPacket(uinfo, payload)
	if err != nil {
		return err
	}
	replyAddr := origAddr
	replyAddr.SetOutbound(false)
	e.driver.CalcChecksums(replyPkt, &replyAddr, 0)
	e.sendNetPacket(replyPkt, &replyAddr)
	return nil
}

// queryDoHWithRecovery executes a DoH query through per-endpoint pooled HTTP/2 clients
// using the current config's DoH failover policy.
func (e *Engine) queryDoHWithRecovery(
	ctx context.Context,
	proxyCfg config.ProxyConfig,
	dohURL string,
	query []byte,
	timeout time.Duration,
) ([]byte, time.Duration, error) {
	resp, age, _, err := e.queryDoHWithRecoveryOutcome(ctx, proxyCfg, dohURL, e.currentDoHFailoverPolicy(), query, timeout)
	return resp, age, err
}

// queryDoHWithRecoveryOutcome executes a DoH query through per-endpoint pooled HTTP/2 clients,
// evicting dead transports on error, retrying once on fast stale-socket EOF/reset failures,
// and failing over strictly according to failoverPolicy while returning structured outcome telemetry.
func (e *Engine) queryDoHWithRecoveryOutcome(
	ctx context.Context,
	proxyCfg config.ProxyConfig,
	dohURL string,
	failoverPolicy string,
	query []byte,
	timeout time.Duration,
) ([]byte, time.Duration, DoHQueryOutcome, error) {
	t0 := time.Now()
	primaryHost := dohHostOf(dohURL)
	outcome := DoHQueryOutcome{
		PrimaryHost: primaryHost,
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	deadline := time.Now().Add(timeout)
	proxyPoolID := dohPoolKey(proxyCfg)

	candidates := buildDoHCandidatesWithPolicy(dohURL, failoverPolicy)
	if len(candidates) == 0 {
		outcome.TotalDuration = time.Since(t0)
		return nil, 0, outcome, fmt.Errorf("empty doh upstream url")
	}
	if e.dohHealth != nil && len(candidates) > 1 {
		candidates = e.dohHealth.OrderCandidates(proxyPoolID, candidates, time.Now())
	}
	if len(candidates) > 0 && dohHostOf(candidates[0]) != primaryHost {
		outcome.PrimaryInCooldown = true
	}

	var (
		lastErr       error
		primaryErrStr string
		failedAny     bool
		failedHost    string
	)
	for i, ep := range candidates {
		if ctx.Err() != nil {
			outcome.TotalDuration = time.Since(t0)
			return nil, 0, outcome, ctx.Err()
		}
		remaining := time.Until(deadline)
		if i > 0 && remaining < 400*time.Millisecond {
			break
		}
		epHost := dohHostOf(ep)
		attemptTimeout := computeDoHAttemptTimeout(remaining, i, len(candidates))
		attemptDeadline := time.Now().Add(attemptTimeout)
		client := e.dohPool.ClientForEndpoint(proxyCfg, ep)
		resp, age, err := QueryDNSOverDoHWithMeta(ctx, client, ep, query, attemptTimeout)
		if err == nil {
			if e.dohHealth != nil {
				e.dohHealth.RecordSuccess(proxyPoolID, ep)
			}
			outcome.ActualHost = epHost
			outcome.ActualURL = ep
			outcome.UsedFallback = epHost != primaryHost
			outcome.PrimaryOK = !outcome.UsedFallback && !failedAny && !outcome.PrimaryInCooldown
			if outcome.UsedFallback && outcome.FailoverCount == 0 {
				outcome.FailoverCount = 1
			}
			outcome.TotalDuration = time.Since(t0)
			if failedAny && e.dohHealth != nil && e.dohHealth.ShouldLogFailover(proxyPoolID, failedHost, time.Now()) {
				log.Printf("[WARN]  DoH upstream %s failed (%s); switched to backup %s via %s",
					failedHost, primaryErrStr, epHost, proxyCfg.Address)
			} else if !failedAny && i == 0 && len(candidates) > 1 && epHost != primaryHost {
				// Primary is currently cooling down; served directly from healthy backup.
				if e.dohHealth != nil && e.dohHealth.ShouldLogFailover(proxyPoolID, primaryHost, time.Now()) {
					log.Printf("[WARN]  DoH upstream %s is in cooldown; routing via backup %s through %s",
						primaryHost, epHost, proxyCfg.Address)
				}
			}
			return resp, age, outcome, nil
		}
		if ctx.Err() != nil {
			outcome.TotalDuration = time.Since(t0)
			return nil, 0, outcome, ctx.Err()
		}

		e.dohPool.ResetEndpointOnError(proxyCfg, ep, client, err)
		if isRetryableStaleConnErr(err) {
			retryBudget := time.Until(attemptDeadline)
			if retryBudget >= 500*time.Millisecond {
				fresh := e.dohPool.ClientForEndpoint(proxyCfg, ep)
				if fresh != client {
					resp2, age2, err2 := QueryDNSOverDoHWithMeta(ctx, fresh, ep, query, retryBudget)
					if err2 == nil {
						if e.dohHealth != nil {
							e.dohHealth.RecordSuccess(proxyPoolID, ep)
						}
						outcome.ActualHost = epHost
						outcome.ActualURL = ep
						outcome.UsedFallback = epHost != primaryHost
						outcome.PrimaryOK = !outcome.UsedFallback && !failedAny && !outcome.PrimaryInCooldown
						if outcome.UsedFallback && outcome.FailoverCount == 0 {
							outcome.FailoverCount = 1
						}
						outcome.TotalDuration = time.Since(t0)
						return resp2, age2, outcome, nil
					}
					if ctx.Err() != nil {
						outcome.TotalDuration = time.Since(t0)
						return nil, 0, outcome, ctx.Err()
					}
					e.dohPool.ResetEndpointOnError(proxyCfg, ep, fresh, err2)
					err = err2
				}
			}
		}

		lastErr = err
		if epHost == primaryHost && outcome.PrimaryErr == "" {
			outcome.PrimaryErr = err.Error()
		}
		if !isDoHFailoverEligibleErr(err) {
			outcome.TotalDuration = time.Since(t0)
			return nil, 0, outcome, err
		}
		if e.dohHealth != nil {
			e.dohHealth.RecordFailure(proxyPoolID, ep, time.Now(), err)
		}
		if !failedAny {
			failedAny = true
			failedHost = epHost
			primaryErrStr = err.Error()
		}
		if i+1 < len(candidates) {
			outcome.FailoverCount++
		}
	}
	outcome.TotalDuration = time.Since(t0)
	return nil, 0, outcome, lastErr
}

func (e *Engine) spawnProxyDNS(
	ctx context.Context,
	cfg *config.Config,
	cacheGen uint64,
	uinfo UDPPacketInfo,
	query []byte,
	meta DNSQueryMeta,
	origAddr windivert.Address,
	pid uint32,
	pinfo proc.Info,
	match config.MatchResult,
) {
	// Fast path: serve from bounded in-memory DNS cache pinned to this config's cacheGen
	// (respecting RD/Opcode/CD/AD/DO/EDNS semantics and decremented remaining TTL).
	if cachedResp, hit := e.dnsCache.GetForQueryGen(cacheGen, match.ProxyKey, meta); hit {
		if err := e.injectUDPDNSReply(uinfo, origAddr, cachedResp); err == nil {
			if cfg.LogLevel == "debug" {
				log.Printf("[DNS]    %-22s (PID %-5d) -> %s (%s) [cache hit] [%s]",
					pinfo.Name, pid, meta.QName, DNSQTypeString(meta.QType), match.RuleName)
			}
			return
		}
	}

	// Singleflight deduplication for cacheable standard recursive IN-class queries:
	// Duplicate concurrent queries (and UDP retransmits during upstream stalls or wake-up)
	// attach to the active flight instead of consuming extra semaphore slots and upstream dials.
	useFlight := e.dnsFlight != nil && meta.IsCacheableQuery()
	var (
		flightKey dnsFlightKey
		flight    *dnsFlight
		dedupKey  string
	)
	makeWaiterCB := func() func([]byte, time.Duration, error) {
		wInfo := uinfo
		wAddr := origAddr
		wTxID := meta.TxID
		return func(resp []byte, age time.Duration, err error) {
			if err != nil || len(resp) < 12 || ctx.Err() != nil {
				return
			}
			wire := applyAgeToDNSResponse(cloneWithTxID(resp, wTxID), age)
			_ = e.injectUDPDNSReply(wInfo, wAddr, wire)
		}
	}
	if useFlight {
		flightKey = makeDNSFlightKeyForMeta(cacheGen, match.ProxyKey, meta)
		dedupKey = fmt.Sprintf("%s:%d->%s:%d#%d", uinfo.SrcIP.String(), uinfo.SrcPort, uinfo.DstIP.String(), uinfo.DstPort, meta.TxID)
		if attached, full := e.dnsFlight.Attach(flightKey, maxDNSFlightWaiters, dedupKey, makeWaiterCB()); attached {
			return
		} else if full {
			log.Printf("[WARN]  DNS proxy concurrency limit reached; dropping query %s (%s) from %s (PID %d)",
				meta.QName, DNSQTypeString(meta.QType), pinfo.Name, pid)
			return
		}
	}

	select {
	case e.dnsSem <- struct{}{}:
	default:
		log.Printf("[WARN]  DNS proxy concurrency limit reached; dropping query %s (%s) from %s (PID %d)",
			meta.QName, DNSQTypeString(meta.QType), pinfo.Name, pid)
		return
	}

	if useFlight {
		var isLeader, full bool
		flight, isLeader, full = e.dnsFlight.StartOrAttach(flightKey, maxDNSFlightWaiters, dedupKey, makeWaiterCB())
		if !isLeader {
			<-e.dnsSem
			if full {
				log.Printf("[WARN]  DNS proxy concurrency limit reached; dropping query %s (%s) from %s (PID %d)",
					meta.QName, DNSQTypeString(meta.QType), pinfo.Name, pid)
			}
			return
		}
	}

	proxyCfg := *match.Proxy
	useDoH := cfg.IsDoHUpstream()
	dohURL := cfg.EffectiveDoHURL()
	dohPolicy := cfg.EffectiveDoHFailoverPolicy()
	dnsHost, dnsPort := cfg.EffectiveDNSUpstream()
	dnsProto := "DNS/UDP"
	if useDoH {
		dnsProto = "DNS/DoH"
	}
	qtypeStr := DNSQTypeString(meta.QType)
	displayHost := meta.QName
	if displayHost == "" {
		displayHost = dnsHost
	} else {
		displayHost = fmt.Sprintf("%s (%s)", displayHost, qtypeStr)
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() { <-e.dnsSem }()

		var (
			resp []byte
			age  time.Duration
			err  error
		)
		finishedFlight := false
		finishFlight := func() int {
			if !useFlight || flight == nil || finishedFlight {
				return 0
			}
			finishedFlight = true
			return e.dnsFlight.Finish(flightKey, flight, resp, age, err)
		}
		defer func() {
			// Guarantee flight cleanup even on unexpected early return or panic.
			finishFlight()
		}()

		var connID uint64
		if e.store != nil {
			connID = e.store.StartProxied(telemetry.ConnRecord{
				PID:        pid,
				ProcName:   pinfo.Name,
				ProcPath:   pinfo.Path,
				TargetHost: displayHost,
				TargetIP:   dnsHost,
				TargetPort: dnsPort,
				Protocol:   dnsProto,
				RuleName:   match.RuleName,
				ProxyKey:   match.ProxyKey,
				ProxyAddr:  proxyCfg.Address,
			})
		}

		var dohOutcome DoHQueryOutcome
		if useDoH {
			resp, age, dohOutcome, err = e.queryDoHWithRecoveryOutcome(ctx, proxyCfg, dohURL, dohPolicy, query, 6*time.Second)
		} else {
			resp, err = QueryDNSOverTCP(ctx, func(dctx context.Context) (net.Conn, error) {
				c, err := upstream.DialContext(dctx, proxyCfg, dnsHost, dnsPort, 5*time.Second)
				if err != nil {
					return nil, err
				}
				if !e.trackConn(c) {
					return nil, context.Canceled
				}
				return &trackedDNSConn{Conn: c, untrack: func() { e.untrackConn(c) }}, nil
			}, query, 5*time.Second)
		}

		if err == nil {
			e.dnsCache.PutForQuery(cacheGen, match.ProxyKey, meta, resp, age)
		}
		coalesced := finishFlight()

		if err != nil {
			if ctx.Err() == nil {
				if coalesced > 0 {
					log.Printf("[ERROR]  %-22s (PID %-5d) -> DNS %-38s via %s (%s) failed: %v [coalesced=%d]",
						pinfo.Name, pid, displayHost, match.ProxyKey, net.JoinHostPort(dnsHost, strconv.Itoa(int(dnsPort))), err, coalesced)
				} else {
					log.Printf("[ERROR]  %-22s (PID %-5d) -> DNS %-38s via %s (%s) failed: %v",
						pinfo.Name, pid, displayHost, match.ProxyKey, net.JoinHostPort(dnsHost, strconv.Itoa(int(dnsPort))), err)
				}
			}
			if e.store != nil {
				e.store.EndProxied(connID, err)
			}
			return
		}

		wireResp := applyAgeToDNSResponse(cloneWithTxID(resp, meta.TxID), age)
		if err := e.injectUDPDNSReply(uinfo, origAddr, wireResp); err != nil {
			if e.store != nil {
				e.store.EndProxied(connID, err)
			}
			return
		}

		if e.store != nil {
			e.store.AddBytes(connID, int64(len(query)), int64(len(resp)))
			e.store.EndProxied(connID, nil)
		}
		upstreamLabel := net.JoinHostPort(dnsHost, strconv.Itoa(int(dnsPort)))
		if useDoH && dohOutcome.UsedFallback && dohOutcome.ActualHost != "" {
			upstreamLabel = fmt.Sprintf("%s->%s:%d", dnsHost, dohOutcome.ActualHost, dnsPort)
		}
		log.Printf("[DNS]    %-22s (PID %-5d) -> %-42s [%s] via %s (%s) [%s]",
			pinfo.Name, pid, displayHost, dnsProto, match.ProxyKey, upstreamLabel, match.RuleName)
	}()
}

type trackedDNSConn struct {
	net.Conn
	once    sync.Once
	untrack func()
}

func (c *trackedDNSConn) Close() error {
	c.once.Do(c.untrack)
	return c.Conn.Close()
}

func (e *Engine) runNetworkLoop(ctx context.Context, readyCh chan<- struct{}) {
	defer e.wg.Done()
	close(readyCh)

	buf := make([]byte, windivert.MTUMax)
	var addr windivert.Address
	transient := 0

	for {
		n, err := e.netHandle.Recv(buf, &addr)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if isTransientWinDivertErr(err) && transient < maxConsecutiveTransientLoopErrs {
				transient++
				time.Sleep(10 * time.Millisecond)
				continue
			}
			e.reportFatal(fmt.Errorf("WinDivert NETWORK recv loop failed: %w", err))
			return
		}
		transient = 0

		pkt := buf[:n]
		info, ok := ParseTCPPacket(pkt)
		if !ok {
			if uinfo, isUDP := ParseUDPPacket(pkt); isUDP {
				e.handleUDP(ctx, pkt, uinfo, &addr)
				continue
			}
			e.sendNetPacket(pkt, &addr)
			continue
		}

		isFinOrRst := info.TCPFlags&(TCPFlagRST|TCPFlagFIN) != 0

		// Case 1: Return path from our local redirect listener -> verify OrigDstIP and reflect back to client.
		if info.SrcPort == e.redirectPort {
			if snap, exists := e.nat.LookupReverse(info.SrcIP, info.DstPort, info.DstIP, isFinOrRst); exists {
				ReflectReverse(pkt, info, snap.OrigDstPort)
				addr.SetOutbound(false)
				e.driver.CalcChecksums(pkt, &addr, 0)
			}
			e.sendNetPacket(pkt, &addr)
			continue
		}

		// Case 2: Already-tracked client outbound stream -> lock-safe state check and reflect.
		isPureSYN := (info.TCPFlags&TCPFlagSYN) != 0 && (info.TCPFlags&TCPFlagACK) == 0
		key := NATKey{ClientIP: info.SrcIP.Unmap(), ClientPort: info.SrcPort}
		if matched, evictedStale := e.nat.MatchForward(key, info.DstIP, info.DstPort, isPureSYN, isFinOrRst); matched {
			ReflectForward(pkt, info, e.redirectPort)
			addr.SetOutbound(false)
			e.driver.CalcChecksums(pkt, &addr, 0)
			e.sendNetPacket(pkt, &addr)
			continue
		} else if !evictedStale && !isPureSYN {
			e.sendNetPacket(pkt, &addr)
			continue
		}

		// Case 3: New outbound TCP SYN -> check process ownership and rules.
		if !isPureSYN {
			e.sendNetPacket(pkt, &addr)
			continue
		}

		// Defense in depth: never reflect IPv6 SYN if IPv6 listener is absent.
		if info.IsIPv6 && e.ln6 == nil {
			e.sendNetPacket(pkt, &addr)
			continue
		}

		cfg := e.currentConfig()
		pid, found := e.lookupPID(ipProtoTCP, info.IsIPv6, info.SrcIP, info.SrcPort)
		var pinfo proc.Info
		isSelfOrProxy := false
		if !found {
			e.warnUnresolvedOwner("TCP", info.DstIP, info.DstPort, 0, false, cfg.EffectiveUnresolvedOwnerPolicy())
		} else {
			isSelfOrProxy = pid == e.selfPID || e.isLocalProxyPID(pid)
			if !isSelfOrProxy {
				pinfo = e.resolver.Lookup(pid)
				if pinfo.Name == "" {
					e.warnUnresolvedOwner("TCP", info.DstIP, info.DstPort, pid, true, cfg.EffectiveUnresolvedOwnerPolicy())
				}
			}
		}

		dec := decideTCP(cfg, info, found, pid, isSelfOrProxy, pinfo)
		switch dec.Action {
		case config.ActionDirect:
			if found && !isSelfOrProxy {
				if e.store != nil {
					e.store.RecordEvent(telemetry.ConnRecord{
						PID:        pid,
						ProcName:   pinfo.Name,
						ProcPath:   pinfo.Path,
						TargetHost: info.DstIP.String(),
						TargetIP:   info.DstIP.String(),
						TargetPort: info.DstPort,
						Protocol:   "IP",
						RuleName:   dec.Match.RuleName,
						Action:     "direct",
					})
				}
				if cfg.LogLevel == "debug" {
					log.Printf("[DIRECT] %-22s (PID %-5d) -> %s [%s]",
						pinfo.Name, pid, net.JoinHostPort(info.DstIP.String(), strconv.Itoa(int(info.DstPort))), dec.Match.RuleName)
				}
			}
			e.sendNetPacket(pkt, &addr)

		case config.ActionBlock:
			if e.store != nil {
				e.store.RecordEvent(telemetry.ConnRecord{
					PID:        pid,
					ProcName:   pinfo.Name,
					ProcPath:   pinfo.Path,
					TargetHost: info.DstIP.String(),
					TargetIP:   info.DstIP.String(),
					TargetPort: info.DstPort,
					Protocol:   "IP",
					RuleName:   dec.Match.RuleName,
					Action:     "block",
				})
			}
			log.Printf("[BLOCK]  %-22s (PID %-5d) -> %s [%s]",
				pinfo.Name, pid, net.JoinHostPort(info.DstIP.String(), strconv.Itoa(int(info.DstPort))), dec.Match.RuleName)

		case config.ActionProxy:
			if dec.Match.Proxy == nil {
				e.sendNetPacket(pkt, &addr)
				continue
			}
			if _, ok := e.nat.TryPut(key, NATEntry{
				OrigDstIP:   info.DstIP.Unmap(),
				OrigDstPort: info.DstPort,
				PID:         pid,
				ProcName:    pinfo.Name,
				ProcPath:    pinfo.Path,
				RuleName:    dec.Match.RuleName,
				ProxyKey:    dec.Match.ProxyKey,
				Proxy:       *dec.Match.Proxy,
				IsSystemDNS: dec.IsSystemDNS,
			}); !ok {
				log.Printf("[WARN]  NAT active 3-tuple conflict on %s:%d -> %s:%d (preserving existing active flow)",
					info.SrcIP.Unmap(), info.SrcPort, info.DstIP.Unmap(), info.DstPort)
				continue
			}
			ReflectForward(pkt, info, e.redirectPort)
			addr.SetOutbound(false)
			e.driver.CalcChecksums(pkt, &addr, 0)
			e.sendNetPacket(pkt, &addr)
		}
	}
}

func (e *Engine) runAcceptLoop(ctx context.Context, ln net.Listener, label string) {
	defer e.wg.Done()
	transient := 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && transient < maxConsecutiveTransientLoopErrs {
				transient++
				time.Sleep(10 * time.Millisecond)
				continue
			}
			e.reportFatal(fmt.Errorf("redirect listener %s accept loop failed: %w", label, err))
			return
		}
		transient = 0
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			e.handleRedirectedConn(ctx, c)
		}(conn)
	}
}

func (e *Engine) handleRedirectedConn(ctx context.Context, clientConn net.Conn) {
	if !e.trackConn(clientConn) {
		return
	}
	defer func() {
		e.untrackConn(clientConn)
		_ = clientConn.Close()
	}()

	localTCP, ok1 := clientConn.LocalAddr().(*net.TCPAddr)
	remoteTCP, ok2 := clientConn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return
	}
	// Under streamdump forward reflection:
	//   localTCP.IP  == original client IP
	//   remoteTCP.IP == original remote DstIP (aliased)
	//   remoteTCP.Port == original client SrcPort
	clientIP := localTCP.AddrPort().Addr().Unmap()
	origDstIP := remoteTCP.AddrPort().Addr().Unmap()
	clientPort := remoteTCP.AddrPort().Port()
	key := NATKey{ClientIP: clientIP, ClientPort: clientPort}

	entry, ok := e.nat.Claim(key, origDstIP)
	if !ok {
		return
	}
	defer e.nat.MarkInactiveClosed(key, entry.Gen)

	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	cfg := e.currentConfig()
	targetHost := entry.OrigDstIP.String()
	targetPort := entry.OrigDstPort
	sniffTag := "IP"
	streamConn := clientConn

	// Per-query TCP:53 dispatcher ensures mixed local + external queries on a single TCP connection
	// follow the exact same split/direct/proxy decision as UDP:53 and handles DoH or TCP-over-proxy.
	if entry.OrigDstPort == 53 && (entry.IsSystemDNS || cfg.ShouldProxyDNSForProxy()) {
		e.handleTCPDNS(ctx, cfg, entry, clientConn)
		return
	}

	if cfg.SniffSNI {
		var res sniff.Result
		streamConn, res = sniff.Peek(clientConn, time.Duration(cfg.SniffTimeoutMs)*time.Millisecond)
		if res.Host != "" {
			targetHost = res.Host
			sniffTag = string(res.Protocol)
		}
	}

	var connID uint64
	if e.store != nil {
		connID = e.store.StartProxied(telemetry.ConnRecord{
			PID:        entry.PID,
			ProcName:   entry.ProcName,
			ProcPath:   entry.ProcPath,
			TargetHost: targetHost,
			TargetIP:   entry.OrigDstIP.String(),
			TargetPort: targetPort,
			Protocol:   sniffTag,
			RuleName:   entry.RuleName,
			ProxyKey:   entry.ProxyKey,
			ProxyAddr:  entry.Proxy.Address,
		})
	}

	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
	log.Printf("[PROXY]  %-22s (PID %-5d) -> %-42s [%s] via %s (%s)",
		entry.ProcName, entry.PID, targetAddr, sniffTag, entry.ProxyKey, entry.Proxy.Address)

	upConn, err := upstream.DialContext(ctx, entry.Proxy, targetHost, targetPort, 12*time.Second)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[ERROR]  %-22s (PID %-5d) -> %s via %s failed: %v",
				entry.ProcName, entry.PID, targetAddr, entry.ProxyKey, err)
		}
		if e.store != nil {
			e.store.EndProxied(connID, err)
		}
		return
	}
	if !e.trackConn(upConn) {
		if e.store != nil {
			e.store.EndProxied(connID, context.Canceled)
		}
		return
	}
	defer func() {
		e.untrackConn(upConn)
		_ = upConn.Close()
	}()

	relayErr := e.relayBidirectional(ctx, streamConn, upConn, connID)
	if e.store != nil {
		e.store.EndProxied(connID, relayErr)
	}
}

// handleTCPDNS handles RFC 1035 TCP:53 streams query-by-query so every DNS question (including
// UDP->TCP TC=1 fallbacks and mixed local+external queries on a single svchost.exe TCP stream)
// executes the exact same routing policy as UDP:53.
func (e *Engine) handleTCPDNS(ctx context.Context, cfg *config.Config, entry NATEntry, clientConn net.Conn) {
	directDialer := func(dctx context.Context) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(entry.OrigDstIP.String(), strconv.Itoa(int(entry.OrigDstPort))))
		if err != nil {
			return nil, err
		}
		if !e.trackConn(c) {
			return nil, context.Canceled
		}
		return &trackedDNSConn{Conn: c, untrack: func() { e.untrackConn(c) }}, nil
	}

	e.serveTCPDNSStream(ctx, cfg, entry, clientConn, directDialer, func(dctx context.Context, pCfg config.ProxyConfig, host string, port uint16) (net.Conn, error) {
		c, err := upstream.DialContext(dctx, pCfg, host, port, 5*time.Second)
		if err != nil {
			return nil, err
		}
		if !e.trackConn(c) {
			return nil, context.Canceled
		}
		return &trackedDNSConn{Conn: c, untrack: func() { e.untrackConn(c) }}, nil
	}, nil)
}

func (e *Engine) serveTCPDNSStream(
	ctx context.Context,
	cfg *config.Config,
	entry NATEntry,
	clientConn net.Conn,
	dialDirect func(context.Context) (net.Conn, error),
	dialProxy func(context.Context, config.ProxyConfig, string, uint16) (net.Conn, error),
	dohClientOverride *http.Client,
) {
	for {
		_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(clientConn, lenBuf[:]); err != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if qLen < 12 || qLen > maxDNSMessageSize {
			return
		}
		query := make([]byte, qLen)
		if _, err := io.ReadFull(clientConn, query); err != nil {
			return
		}

		// Atomically load (config, dnsGen) together so ReloadConfig can never pair a new
		// config snapshot with an old DNS cache generation (or vice versa).
		st := e.currentState()
		var (
			curCfg   *config.Config
			cacheGen uint64
		)
		if st != nil {
			curCfg = st.cfg
			cacheGen = st.dnsGen
		} else {
			curCfg = cfg
			cacheGen = e.dnsCache.Generation()
		}
		meta, validMeta := ParseDNSQueryMeta(query)

		useProxy := true
		proxyKey := entry.ProxyKey
		proxyCfg := entry.Proxy
		ruleName := entry.RuleName
		if entry.IsSystemDNS {
			if validMeta {
				pOK, rName, pKey, pCfg := decideSystemDNS(curCfg, meta.QName)
				useProxy = pOK
				if pOK && pCfg != nil {
					ruleName = rName
					proxyKey = pKey
					proxyCfg = *pCfg
				}
			} else {
				useProxy = false
			}
		} else if curCfg != nil {
			if !curCfg.ShouldProxyDNSForProxy() {
				return
			}
			if entry.ProcName != "" {
				match := curCfg.Match(entry.ProcName, entry.ProcPath, entry.OrigDstPort)
				if isKernelSystemDefaultBypass(entry.PID, match) {
					match = config.MatchResult{RuleName: "SystemKernelGuard", Action: config.ActionDirect}
				}
				switch match.Action {
				case config.ActionBlock:
					return
				case config.ActionDirect:
					if dialDirect == nil {
						return
					}
					useProxy = false
					ruleName = match.RuleName
				case config.ActionProxy:
					if match.Proxy == nil {
						return
					}
					proxyKey = match.ProxyKey
					proxyCfg = *match.Proxy
					ruleName = match.RuleName
				}
			} else if proxyKey != "" {
				// Always refresh the proxy definition from the current live config so an
				// existing long-lived TCP:53 stream cannot dial a stale proxy after hot-reload
				// and write its response into the new cache generation.
				freshProxy, ok := curCfg.Proxies[proxyKey]
				if !ok {
					return
				}
				proxyCfg = freshProxy
			}
		}

		var (
			resp []byte
			err  error
		)

		if !useProxy {
			if dialDirect == nil {
				return
			}
			resp, err = QueryDNSOverTCP(ctx, dialDirect, query, 5*time.Second)
			if err == nil && e.store != nil && validMeta {
				e.store.RecordEvent(telemetry.ConnRecord{
					PID:        entry.PID,
					ProcName:   entry.ProcName,
					ProcPath:   entry.ProcPath,
					TargetHost: fmt.Sprintf("%s (%s)", meta.QName, DNSQTypeString(meta.QType)),
					TargetIP:   entry.OrigDstIP.String(),
					TargetPort: entry.OrigDstPort,
					Protocol:   "DNS/TCP",
					RuleName:   "SystemDNS(direct)",
					Action:     "direct",
				})
			}
		} else {
			var hit bool
			if validMeta {
				resp, hit = e.dnsCache.GetForQueryGen(cacheGen, proxyKey, meta)
			}
			if !hit {
				useDoH := curCfg.IsDoHUpstream()
				dohURL := curCfg.EffectiveDoHURL()
				dohPolicy := curCfg.EffectiveDoHFailoverPolicy()
				dnsHost, dnsPort := curCfg.EffectiveDNSUpstream()

				var connID uint64
				if e.store != nil && validMeta {
					proto := "DNS/TCP"
					if useDoH {
						proto = "DNS/DoH"
					}
					connID = e.store.StartProxied(telemetry.ConnRecord{
						PID:        entry.PID,
						ProcName:   entry.ProcName,
						ProcPath:   entry.ProcPath,
						TargetHost: fmt.Sprintf("%s (%s)", meta.QName, DNSQTypeString(meta.QType)),
						TargetIP:   dnsHost,
						TargetPort: dnsPort,
						Protocol:   proto,
						RuleName:   ruleName,
						ProxyKey:   proxyKey,
						ProxyAddr:  proxyCfg.Address,
					})
				}

				var age time.Duration
				doUpstream := func() ([]byte, time.Duration, error) {
					if useDoH {
						if dohClientOverride != nil {
							return QueryDNSOverDoHWithMeta(ctx, dohClientOverride, dohURL, query, 5*time.Second)
						}
						r, a, _, qErr := e.queryDoHWithRecoveryOutcome(ctx, proxyCfg, dohURL, dohPolicy, query, 6*time.Second)
						return r, a, qErr
					}
					r, qErr := QueryDNSOverTCP(ctx, func(dctx context.Context) (net.Conn, error) {
						return dialProxy(dctx, proxyCfg, dnsHost, dnsPort)
					}, query, 5*time.Second)
					return r, 0, qErr
				}
				shared := false
				if e.dnsFlight != nil && validMeta && meta.IsCacheableQuery() {
					fKey := makeDNSFlightKeyForMeta(cacheGen, proxyKey, meta)
					resp, age, shared, err = e.dnsFlight.Do(ctx, fKey, meta.TxID, doUpstream)
				} else {
					resp, age, err = doUpstream()
				}
				if err == nil {
					if validMeta && !shared {
						e.dnsCache.PutForQuery(cacheGen, proxyKey, meta, resp, age)
					}
					resp = applyAgeToDNSResponse(resp, age)
				}
				if e.store != nil && connID != 0 {
					if err == nil {
						e.store.AddBytes(connID, int64(len(query)), int64(len(resp)))
					}
					e.store.EndProxied(connID, err)
				}
			}
		}

		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[ERROR]  %-22s (PID %-5d) -> TCP-DNS failed: %v", entry.ProcName, entry.PID, err)
			}
			return
		}
		if len(resp) < 12 || len(resp) > maxDNSMessageSize {
			log.Printf("[ERROR]  %-22s (PID %-5d) -> TCP-DNS response length out of bounds (%d bytes)", entry.ProcName, entry.PID, len(resp))
			return
		}

		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
		copy(out[2:], resp)
		_ = clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := clientConn.Write(out); err != nil {
			return
		}
	}
}

type countingWriter struct {
	w      io.Writer
	onByte func(n int64)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 && c.onByte != nil {
		c.onByte(int64(n))
	}
	return n, err
}

func (e *Engine) relayBidirectional(ctx context.Context, client, up net.Conn, connID uint64) error {
	return e.relayBidirectionalWithTimeouts(ctx, client, up, connID, defaultRelayHalfCloseTimeout, defaultRelayIdleTimeout)
}

func (e *Engine) relayBidirectionalWithTimeouts(ctx context.Context, client, up net.Conn, connID uint64, halfCloseTimeout, idleTimeout time.Duration) error {
	var (
		wg           sync.WaitGroup
		lastActivity atomic.Int64
		halfClosed   atomic.Bool
		timedOut     atomic.Bool
		errMu        sync.Mutex
		firstIOErr   error
	)
	lastActivity.Store(time.Now().UnixNano())

	doneCh := make(chan struct{})
	if idleTimeout > 0 || halfCloseTimeout > 0 {
		tickInterval := 5 * time.Second
		if halfCloseTimeout > 0 && halfCloseTimeout/4 < tickInterval {
			tickInterval = halfCloseTimeout / 4
		}
		if idleTimeout > 0 && idleTimeout/4 < tickInterval {
			tickInterval = idleTimeout / 4
		}
		if tickInterval < 10*time.Millisecond {
			tickInterval = 10 * time.Millisecond
		}
		go func() {
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-doneCh:
					return
				case now := <-ticker.C:
					limit := idleTimeout
					if halfClosed.Load() && halfCloseTimeout > 0 && (limit <= 0 || halfCloseTimeout < limit) {
						limit = halfCloseTimeout
					}
					if limit > 0 && now.Sub(time.Unix(0, lastActivity.Load())) >= limit {
						timedOut.Store(true)
						_ = client.SetDeadline(now)
						_ = up.SetDeadline(now)
						return
					}
				}
			}
		}()
	}

	wg.Add(2)

	copyDir := func(dst, src net.Conn, isTx bool) {
		defer wg.Done()
		w := &countingWriter{
			w: dst,
			onByte: func(n int64) {
				lastActivity.Store(time.Now().UnixNano())
				if e.store != nil && connID != 0 {
					if isTx {
						e.store.AddBytes(connID, n, 0)
					} else {
						e.store.AddBytes(connID, 0, n)
					}
				}
			},
		}
		_, err := io.Copy(w, src)
		if err != nil {
			errMu.Lock()
			if firstIOErr == nil && !timedOut.Load() {
				firstIOErr = err
			}
			errMu.Unlock()
			// Non-EOF error (RST / broken pipe / deadline): unblock the peer direction immediately.
			now := time.Now()
			_ = dst.SetDeadline(now)
			_ = src.SetDeadline(now)
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		lastActivity.Store(time.Now().UnixNano())
		halfClosed.Store(true)
	}

	go copyDir(up, client, true)
	go copyDir(client, up, false)
	wg.Wait()
	close(doneCh)

	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if timedOut.Load() {
		if halfClosed.Load() {
			// Half-closed connection where peer never sent FIN: clean idle expiry.
			return nil
		}
		return errRelayTimeout
	}
	return firstIOErr
}

func (e *Engine) runSweeper(ctx context.Context) {
	defer e.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.refreshLocalProxyPIDs(e.currentConfig())
			ticks++
			if ticks%3 != 0 {
				continue
			}
			e.nat.Sweep(now, 30*time.Second, 60*time.Second)
			e.sockMu.Lock()
			for k, v := range e.sockCache {
				if now.Sub(v.Timestamp) > sockCacheSweepTTL {
					delete(e.sockCache, k)
				}
			}
			e.sockMu.Unlock()
			e.udpLogMu.Lock()
			for k, t := range e.udpLastLog {
				if now.Sub(t) > time.Minute {
					delete(e.udpLastLog, k)
				}
			}
			e.udpLogMu.Unlock()
			e.missLogMu.Lock()
			for k, t := range e.missLastLog {
				if now.Sub(t) > time.Minute {
					delete(e.missLastLog, k)
				}
			}
			e.missLogMu.Unlock()
			e.dnsCache.Sweep(now)
		}
	}
}
