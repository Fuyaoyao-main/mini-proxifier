package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
)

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

// Engine runs WinDivert SOCKET + NETWORK interception and the local transparent proxy relay.
type Engine struct {
	cfgPtr       atomic.Pointer[config.Config]
	redirectPort uint16
	selfPID      uint32
	resolver     *proc.Resolver
	nat          *NATTable
	store        *telemetry.Store
	sysGuard     *sysproxy.Guard
	sockMu       sync.RWMutex
	sockCache    map[sockCacheKey]sockCacheVal
	udpLogMu     sync.Mutex
	udpLastLog   map[udpLogKey]time.Time
	missLogMu    sync.Mutex
	missLastLog  map[string]time.Time
	dnsSem       chan struct{}
	dnsCache     *DNSCache
	dohPool      *DoHClientPool
	proxyPIDMu   sync.RWMutex
	proxyPIDs    map[uint32]struct{}

	netSendMu  sync.RWMutex
	netClosed  bool
	netHandle  *windivert.Handle
	sockHandle *windivert.Handle
	ln4        net.Listener
	ln6        net.Listener
	wg         sync.WaitGroup

	connMu      sync.Mutex
	stopping    bool
	activeConns map[net.Conn]struct{}
}

func New(cfg *config.Config) *Engine {
	return NewWithStore(cfg, nil)
}

func NewWithStore(cfg *config.Config, store *telemetry.Store) *Engine {
	return NewWithCallbacks(cfg, store, nil)
}

func NewWithCallbacks(cfg *config.Config, store *telemetry.Store, onSysProxyChange func()) *Engine {
	e := &Engine{
		redirectPort: cfg.RedirectPort,
		selfPID:      uint32(os.Getpid()),
		resolver:     proc.NewResolver(),
		nat:          NewNATTable(),
		store:        store,
		sysGuard:     sysproxy.NewGuard(onSysProxyChange),
		sockCache:    make(map[sockCacheKey]sockCacheVal, 512),
		udpLastLog:   make(map[udpLogKey]time.Time, 64),
		missLastLog:  make(map[string]time.Time, 32),
		dnsSem:       make(chan struct{}, 128),
		dnsCache:     NewDNSCache(),
		dohPool:      NewDoHClientPool(),
		proxyPIDs:    make(map[uint32]struct{}, 4),
		activeConns:  make(map[net.Conn]struct{}, 64),
	}
	e.cfgPtr.Store(cfg.Clone())
	e.refreshLocalProxyPIDs(cfg)
	return e
}

// ReloadConfig atomically swaps rules, proxies, SNI, QUIC, DNS, and system-proxy takeover settings while running.
func (e *Engine) ReloadConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	cloned := cfg.Clone()
	e.cfgPtr.Store(cloned)
	e.refreshLocalProxyPIDs(cloned)
	e.dnsCache.Clear()
	e.dohPool.CloseAll()
	e.syncSystemProxy(cloned)
	log.Printf("[READY] Rules & proxies hot-reloaded (%d rules, %d proxies, default=%s, sysproxy_takeover=%v, block_quic=%v, block_udp=%v, proxy_dns=%v, sys_dns=%s, dns_upstream=%s)",
		len(cloned.Rules), len(cloned.Proxies), cloned.DefaultAction, cloned.DisableSystemProxy,
		cloned.ShouldBlockQUICForProxy(), cloned.ShouldBlockUDPForProxy(), cloned.ShouldProxyDNSForProxy(),
		cloned.EffectiveSystemDNSMode(), cloned.DNSUpstream)
}

func (e *Engine) syncSystemProxy(cfg *config.Config) {
	if e.sysGuard == nil || cfg == nil {
		return
	}
	if cfg.DisableSystemProxy {
		if err := e.sysGuard.Start(cfg.ShouldRestoreSystemProxy()); err != nil {
			log.Printf("[WARN]  System proxy takeover failed: %v", err)
		}
	} else {
		e.sysGuard.Stop()
	}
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

func (e *Engine) currentConfig() *config.Config {
	return e.cfgPtr.Load()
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

func (e *Engine) Run(ctx context.Context) error {
	if err := windivert.Init(""); err != nil {
		return err
	}

	cfg := e.currentConfig()
	e.redirectPort = cfg.RedirectPort
	e.refreshLocalProxyPIDs(cfg)

	addrStr := fmt.Sprintf("0.0.0.0:%d", e.redirectPort)
	ln4, err := net.Listen("tcp4", addrStr)
	if err != nil {
		return fmt.Errorf("listen tcp4 %s: %w", addrStr, err)
	}
	e.ln4 = ln4

	addr6Str := fmt.Sprintf("[::]:%d", e.redirectPort)
	ln6, err6 := net.Listen("tcp6", addr6Str)
	if err6 != nil {
		log.Printf("[WARN]  IPv6 listener %s unavailable (%v); continuing with IPv4 only", addr6Str, err6)
	} else {
		e.ln6 = ln6
	}

	// Open WinDivert SOCKET layer (sniff-only) to cache PID on TCP/UDP BIND & CONNECT immediately.
	sockH, err := windivert.Open("tcp or udp", windivert.LayerSocket, 0, windivert.FlagSniff|windivert.FlagRecvOnly)
	if err != nil {
		e.closeListeners()
		return fmt.Errorf("open WinDivert SOCKET layer: %w", err)
	}
	e.sockHandle = sockH

	// Open WinDivert NETWORK layer for outbound non-loopback TCP and UDP packets.
	// Inbound downloads and loopback traffic bypass user-space completely; direct-rule UDP is re-injected immediately.
	netH, err := windivert.Open("outbound and !loopback and (tcp or udp)", windivert.LayerNetwork, 0, 0)
	if err != nil {
		_ = sockH.Close()
		e.closeListeners()
		return fmt.Errorf("open WinDivert NETWORK layer: %w", err)
	}
	_ = netH.SetParam(windivert.ParamQueueLength, 16384)
	_ = netH.SetParam(windivert.ParamQueueSize, 33554432)
	e.netSendMu.Lock()
	e.netHandle = netH
	e.netClosed = false
	e.netSendMu.Unlock()

	// Activate system proxy takeover guard if configured (and always stop/restore on exit).
	e.syncSystemProxy(cfg)
	defer e.sysGuard.Stop()

	log.Printf("[READY] Mini-Proxifier active | redirect_port=%d | bypass_private=%v | sniff_sni=%v | sysproxy_takeover=%v | block_quic=%v | block_udp=%v | proxy_dns=%v | sys_dns=%s | dns_upstream=%s",
		e.redirectPort, cfg.BypassPrivateIPs, cfg.SniffSNI, cfg.DisableSystemProxy,
		cfg.ShouldBlockQUICForProxy(), cfg.ShouldBlockUDPForProxy(), cfg.ShouldProxyDNSForProxy(),
		cfg.EffectiveSystemDNSMode(), cfg.DNSUpstream)
	for _, r := range cfg.Rules {
		if !r.IsEnabled() {
			continue
		}
		target := string(r.Action)
		if r.Action == config.ActionProxy {
			p := cfg.Proxies[r.Proxy]
			target = fmt.Sprintf("proxy:%s (%s)", r.Proxy, p.Address)
			if c, err := net.DialTimeout("tcp", p.Address, 800*time.Millisecond); err != nil {
				log.Printf("[WARN]  Upstream proxy %q (%s) is NOT reachable right now (%v)! Make sure your proxy client is running in non-TUN local port mode.",
					r.Proxy, p.Address, err)
			} else {
				_ = c.Close()
			}
		}
		log.Printf("[RULE]  %-18s processes=%v -> %s", r.Name, r.Processes, target)
	}
	log.Printf("[RULE]  %-18s -> %s", "Default", cfg.DefaultAction)

	e.wg.Add(1)
	go e.runAcceptLoop(ctx, ln4)
	if ln6 != nil {
		e.wg.Add(1)
		go e.runAcceptLoop(ctx, ln6)
	}

	e.wg.Add(1)
	go e.runSocketLoop()

	e.wg.Add(1)
	go e.runSweeper(ctx)

	e.wg.Add(1)
	go e.runNetworkLoop(ctx)

	<-ctx.Done()
	log.Printf("[STOP]  Shutting down WinDivert handles and listeners...")
	e.shutdown()
	e.wg.Wait()
	if err := windivert.UnloadDriver(); err != nil {
		log.Printf("[WARN]  WinDivert kernel driver service unload skipped: %v", err)
	} else {
		log.Printf("[STOP]  WinDivert kernel driver unloaded cleanly.")
	}
	return nil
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
	if !e.netClosed && e.netHandle != nil {
		_, _ = e.netHandle.Send(pkt, addr)
	}
	e.netSendMu.RUnlock()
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
}

func (e *Engine) runSocketLoop() {
	defer e.wg.Done()
	var addr windivert.Address
	for {
		_, err := e.sockHandle.Recv(nil, &addr)
		if err != nil {
			return
		}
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
	if ok && time.Since(val.Timestamp) < 2*time.Minute {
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

func (e *Engine) warnUnresolvedOwner(protoLabel string, dstIP netip.Addr, dstPort uint16, pid uint32, found bool) {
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
		log.Printf("[WARN]  Unresolved %s socket owner -> %s:%d (passed through direct)", protoLabel, dstIP.String(), dstPort)
	} else {
		log.Printf("[WARN]  Unresolved process image for PID %d on %s -> %s:%d (matched via Default)", pid, protoLabel, dstIP.String(), dstPort)
	}
}

func (e *Engine) handleUDP(ctx context.Context, pkt []byte, uinfo UDPPacketInfo, addr *windivert.Address) {
	// Never interfere with LAN discovery / DHCP / broadcast / multicast / link-local UDP traffic.
	if IsLocalControlUDPPort(uinfo.DstPort) ||
		uinfo.DstIP.IsMulticast() ||
		uinfo.DstIP.IsLinkLocalUnicast() ||
		uinfo.DstIP.IsLinkLocalMulticast() ||
		uinfo.DstIP.IsUnspecified() ||
		uinfo.DstIP == ipv4Broadcast {
		e.sendNetPacket(pkt, addr)
		return
	}

	cfg := e.currentConfig()

	// Branch 1: Outbound UDP:53 (DNS) -> intercept for proxied processes (and Windows Dnscache svchost.exe
	// according to system_dns_mode) and resolve remotely via upstream proxy TCP tunnel to eliminate DNS leaks.
	if uinfo.DstPort == 53 {
		pid, found := e.lookupPID(ipProtoUDP, uinfo.IsIPv6, uinfo.SrcIP, uinfo.SrcPort)
		if !found || pid == e.selfPID || e.isLocalProxyPID(pid) {
			if !found {
				e.warnUnresolvedOwner("UDP/DNS", uinfo.DstIP, uinfo.DstPort, 0, false)
			}
			e.sendNetPacket(pkt, addr)
			return
		}
		pinfo := e.resolver.Lookup(pid)
		if pinfo.Name == "" {
			e.warnUnresolvedOwner("UDP/DNS", uinfo.DstIP, uinfo.DstPort, pid, true)
		}
		match := cfg.Match(pinfo.Name, pinfo.Path, uinfo.DstPort)
		if isKernelSystemDefaultBypass(pid, match) {
			e.sendNetPacket(pkt, addr)
			return
		}

		// Windows Dnscache (svchost.exe) special handling: governed by system_dns_mode
		// unless the user explicitly configured a dedicated non-Default rule for svchost.exe.
		if strings.EqualFold(pinfo.Name, "svchost.exe") && (match.RuleName == "Default" || match.Action == config.ActionDirect) {
			sysMode := cfg.EffectiveSystemDNSMode()
			if sysMode == config.SystemDNSOff {
				e.sendNetPacket(pkt, addr)
				return
			}
			if uinfo.PayloadLen >= 12 && uinfo.PayloadOff+uinfo.PayloadLen <= len(pkt) {
				rawPayload := pkt[uinfo.PayloadOff : uinfo.PayloadOff+uinfo.PayloadLen]
				if meta, ok := ParseDNSQueryMeta(rawPayload); ok {
					if sysMode == config.SystemDNSSplit && cfg.ShouldDirectSystemDNS(meta.QName) {
						e.sendNetPacket(pkt, addr)
						return
					}
					if pKey, pCfg := cfg.ResolveSystemDNSProxy(); pCfg != nil {
						queryCopy := make([]byte, len(rawPayload))
						copy(queryCopy, rawPayload)
						addrCopy := *addr
						sysMatch := config.MatchResult{
							RuleName: "SystemDNS(" + sysMode + ")",
							Action:   config.ActionProxy,
							ProxyKey: pKey,
							Proxy:    pCfg,
						}
						e.spawnProxyDNS(ctx, cfg, uinfo, queryCopy, meta, addrCopy, pid, pinfo, sysMatch)
						return
					}
				}
			}
			e.sendNetPacket(pkt, addr)
			return
		}

		switch match.Action {
		case config.ActionBlock:
			if e.shouldLogUDPDrop(pid, uinfo.DstIP, uinfo.DstPort) {
				if e.store != nil {
					e.store.RecordEvent(telemetry.ConnRecord{
						PID:        pid,
						ProcName:   pinfo.Name,
						ProcPath:   pinfo.Path,
						TargetHost: uinfo.DstIP.String(),
						TargetIP:   uinfo.DstIP.String(),
						TargetPort: uinfo.DstPort,
						Protocol:   "DNS/UDP",
						RuleName:   match.RuleName,
						Action:     "block",
					})
				}
				log.Printf("[BLOCK]  %-22s (PID %-5d) -> %s:%d [DNS/UDP blocked] [%s]",
					pinfo.Name, pid, uinfo.DstIP.String(), uinfo.DstPort, match.RuleName)
			}
			return

		case config.ActionProxy:
			if cfg.ShouldProxyDNSForProxy() && match.Proxy != nil {
				if uinfo.PayloadLen >= 12 && uinfo.PayloadOff+uinfo.PayloadLen <= len(pkt) {
					queryCopy := make([]byte, uinfo.PayloadLen)
					copy(queryCopy, pkt[uinfo.PayloadOff:uinfo.PayloadOff+uinfo.PayloadLen])
					if meta, ok := ParseDNSQueryMeta(queryCopy); ok {
						addrCopy := *addr
						e.spawnProxyDNS(ctx, cfg, uinfo, queryCopy, meta, addrCopy, pid, pinfo, match)
						return
					}
				}
				// Drop malformed/unhandled DNS packets from proxied processes rather than leaking them directly.
				return
			}
		}

		// Direct processes (or proxy_dns_for_proxy disabled) pass through untouched.
		e.sendNetPacket(pkt, addr)
		return
	}

	// Branch 2: Non-DNS outbound UDP (QUIC:443, WebRTC STUN/TURN, etc.).
	wantBlock := (uinfo.DstPort == 443 && (cfg.ShouldBlockQUICForProxy() || cfg.ShouldBlockUDPForProxy())) ||
		(uinfo.DstPort != 443 && cfg.ShouldBlockUDPForProxy())
	if !wantBlock {
		e.sendNetPacket(pkt, addr)
		return
	}
	if cfg.BypassPrivateIPs && IsPrivateOrSpecial(uinfo.DstIP) {
		e.sendNetPacket(pkt, addr)
		return
	}

	pid, found := e.lookupPID(ipProtoUDP, uinfo.IsIPv6, uinfo.SrcIP, uinfo.SrcPort)
	if !found || pid == e.selfPID || e.isLocalProxyPID(pid) {
		if !found {
			e.warnUnresolvedOwner("UDP", uinfo.DstIP, uinfo.DstPort, 0, false)
		}
		e.sendNetPacket(pkt, addr)
		return
	}

	pinfo := e.resolver.Lookup(pid)
	if pinfo.Name == "" {
		e.warnUnresolvedOwner("UDP", uinfo.DstIP, uinfo.DstPort, pid, true)
	}
	match := cfg.Match(pinfo.Name, pinfo.Path, uinfo.DstPort)
	if isKernelSystemDefaultBypass(pid, match) {
		e.sendNetPacket(pkt, addr)
		return
	}
	if match.Action == config.ActionProxy || match.Action == config.ActionBlock {
		protoTag := "UDP/WebRTC"
		reason := "UDP dropped -> anti-WebRTC leak"
		if uinfo.DstPort == 443 {
			protoTag = "QUIC/UDP"
			reason = "QUIC/UDP dropped -> TCP fallback"
		}
		if e.shouldLogUDPDrop(pid, uinfo.DstIP, uinfo.DstPort) {
			if e.store != nil {
				e.store.RecordEvent(telemetry.ConnRecord{
					PID:        pid,
					ProcName:   pinfo.Name,
					ProcPath:   pinfo.Path,
					TargetHost: uinfo.DstIP.String(),
					TargetIP:   uinfo.DstIP.String(),
					TargetPort: uinfo.DstPort,
					Protocol:   protoTag,
					RuleName:   match.RuleName,
					Action:     "block",
				})
			}
			log.Printf("[BLOCK]  %-22s (PID %-5d) -> %s:%d [%s] [%s]",
				pinfo.Name, pid, uinfo.DstIP.String(), uinfo.DstPort, reason, match.RuleName)
		}
		return
	}

	// Direct processes (e.g., Edge, games) pass through untouched.
	e.sendNetPacket(pkt, addr)
}

func (e *Engine) spawnProxyDNS(
	ctx context.Context,
	cfg *config.Config,
	uinfo UDPPacketInfo,
	query []byte,
	meta DNSQueryMeta,
	origAddr windivert.Address,
	pid uint32,
	pinfo proc.Info,
	match config.MatchResult,
) {
	// Fast path: serve from bounded in-memory DNS cache (<1ms, zero upstream TCP round-trip).
	if cachedResp, hit := e.dnsCache.Get(match.ProxyKey, meta.QName, meta.QType, meta.TxID); hit {
		if replyPkt, err := BuildUDPReplyPacket(uinfo, cachedResp); err == nil {
			replyAddr := origAddr
			replyAddr.SetOutbound(false)
			windivert.CalcChecksums(replyPkt, &replyAddr, 0)
			e.sendNetPacket(replyPkt, &replyAddr)
			if cfg.LogLevel == "debug" {
				log.Printf("[DNS]    %-22s (PID %-5d) -> %s (%s) [cache hit] [%s]",
					pinfo.Name, pid, meta.QName, DNSQTypeString(meta.QType), match.RuleName)
			}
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

	proxyCfg := *match.Proxy
	useDoH := cfg.IsDoHUpstream()
	dohURL := cfg.EffectiveDoHURL()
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

		var (
			resp []byte
			err  error
		)
		if useDoH {
			resp, err = QueryDNSOverDoH(ctx, e.dohPool.ClientFor(proxyCfg), dohURL, query, 5*time.Second)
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

		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[ERROR]  %-22s (PID %-5d) -> DNS %-38s via %s (%s) failed: %v",
					pinfo.Name, pid, displayHost, match.ProxyKey, net.JoinHostPort(dnsHost, strconv.Itoa(int(dnsPort))), err)
			}
			if e.store != nil {
				e.store.EndProxied(connID, err)
			}
			return
		}

		e.dnsCache.Put(match.ProxyKey, meta.QName, meta.QType, resp)

		replyPkt, err := BuildUDPReplyPacket(uinfo, resp)
		if err != nil {
			if e.store != nil {
				e.store.EndProxied(connID, err)
			}
			return
		}

		replyAddr := origAddr
		replyAddr.SetOutbound(false)
		windivert.CalcChecksums(replyPkt, &replyAddr, 0)
		e.sendNetPacket(replyPkt, &replyAddr)

		if e.store != nil {
			e.store.AddBytes(connID, int64(len(query)), int64(len(resp)))
			e.store.EndProxied(connID, nil)
		}
		log.Printf("[DNS]    %-22s (PID %-5d) -> %-42s [%s] via %s (%s) [%s]",
			pinfo.Name, pid, displayHost, dnsProto, match.ProxyKey, net.JoinHostPort(dnsHost, strconv.Itoa(int(dnsPort))), match.RuleName)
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

func (e *Engine) runNetworkLoop(ctx context.Context) {
	defer e.wg.Done()
	buf := make([]byte, windivert.MTUMax)
	var addr windivert.Address

	for {
		n, err := e.netHandle.Recv(buf, &addr)
		if err != nil {
			return
		}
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

		// Case 1: Return path from our local redirect listener -> reflect back to client.
		if info.SrcPort == e.redirectPort {
			key := NATKey{ClientIP: info.SrcIP, ClientPort: info.DstPort}
			if entry, exists := e.nat.Get(key); exists {
				ReflectReverse(pkt, info, entry.OrigDstPort)
				addr.SetOutbound(false)
				windivert.CalcChecksums(pkt, &addr, 0)
				e.nat.Touch(key)
				if info.TCPFlags&(TCPFlagRST|TCPFlagFIN) != 0 {
					e.nat.MarkClosed(key)
				}
			}
			e.sendNetPacket(pkt, &addr)
			continue
		}

		// Case 2: Already-tracked client outbound stream -> reflect to local redirect listener.
		isPureSYN := (info.TCPFlags&TCPFlagSYN) != 0 && (info.TCPFlags&TCPFlagACK) == 0
		key := NATKey{ClientIP: info.SrcIP, ClientPort: info.SrcPort}
		if entry, exists := e.nat.Get(key); exists {
			if entry.OrigDstIP == info.DstIP && entry.OrigDstPort == info.DstPort && (!isPureSYN || entry.Active || entry.ClosedAt.IsZero()) {
				ReflectForward(pkt, info, e.redirectPort)
				addr.SetOutbound(false)
				windivert.CalcChecksums(pkt, &addr, 0)
				e.nat.Touch(key)
				if info.TCPFlags&(TCPFlagRST|TCPFlagFIN) != 0 {
					e.nat.MarkClosed(key)
				}
				e.sendNetPacket(pkt, &addr)
				continue
			}
			if isPureSYN {
				e.nat.Delete(key)
			} else {
				e.sendNetPacket(pkt, &addr)
				continue
			}
		}

		// Case 3: New outbound TCP SYN -> check private-IP bypass, process ownership, and rules.
		if !isPureSYN {
			e.sendNetPacket(pkt, &addr)
			continue
		}

		cfg := e.currentConfig()
		// Keep TCP:53 eligible for process matching when proxy_dns_for_proxy or system_dns_mode is active,
		// so even LAN router DNS servers (e.g. 192.168.1.1:53) are redirected through the proxy.
		dnsInterceptEnabled := info.DstPort == 53 && (cfg.ShouldProxyDNSForProxy() || cfg.EffectiveSystemDNSMode() != config.SystemDNSOff)
		if cfg.BypassPrivateIPs && IsPrivateOrSpecial(info.DstIP) && !dnsInterceptEnabled {
			e.sendNetPacket(pkt, &addr)
			continue
		}

		pid, found := e.lookupPID(ipProtoTCP, info.IsIPv6, info.SrcIP, info.SrcPort)
		if !found || pid == e.selfPID || e.isLocalProxyPID(pid) {
			if !found {
				e.warnUnresolvedOwner("TCP", info.DstIP, info.DstPort, 0, false)
			}
			e.sendNetPacket(pkt, &addr)
			continue
		}

		pinfo := e.resolver.Lookup(pid)
		if pinfo.Name == "" {
			e.warnUnresolvedOwner("TCP", info.DstIP, info.DstPort, pid, true)
		}
		match := cfg.Match(pinfo.Name, pinfo.Path, info.DstPort)
		if isKernelSystemDefaultBypass(pid, match) {
			match = config.MatchResult{RuleName: "SystemKernelGuard", Action: config.ActionDirect}
		}

		// When system_dns_mode is active, also redirect TCP:53 fallback queries from svchost.exe (Dnscache).
		if info.DstPort == 53 && strings.EqualFold(pinfo.Name, "svchost.exe") &&
			(match.RuleName == "Default" || match.Action == config.ActionDirect) {
			if cfg.EffectiveSystemDNSMode() != config.SystemDNSOff {
				if pKey, pCfg := cfg.ResolveSystemDNSProxy(); pCfg != nil {
					match = config.MatchResult{
						RuleName: "SystemDNS(" + cfg.EffectiveSystemDNSMode() + ")",
						Action:   config.ActionProxy,
						ProxyKey: pKey,
						Proxy:    pCfg,
					}
				}
			} else {
				match.Action = config.ActionDirect
			}
		}

		switch match.Action {
		case config.ActionDirect:
			if e.store != nil {
				e.store.RecordEvent(telemetry.ConnRecord{
					PID:        pid,
					ProcName:   pinfo.Name,
					ProcPath:   pinfo.Path,
					TargetHost: info.DstIP.String(),
					TargetIP:   info.DstIP.String(),
					TargetPort: info.DstPort,
					Protocol:   "IP",
					RuleName:   match.RuleName,
					Action:     "direct",
				})
			}
			if cfg.LogLevel == "debug" {
				log.Printf("[DIRECT] %-22s (PID %-5d) -> %s [%s]",
					pinfo.Name, pid, net.JoinHostPort(info.DstIP.String(), strconv.Itoa(int(info.DstPort))), match.RuleName)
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
					RuleName:   match.RuleName,
					Action:     "block",
				})
			}
			log.Printf("[BLOCK]  %-22s (PID %-5d) -> %s [%s]",
				pinfo.Name, pid, net.JoinHostPort(info.DstIP.String(), strconv.Itoa(int(info.DstPort))), match.RuleName)

		case config.ActionProxy:
			if match.Proxy == nil {
				e.sendNetPacket(pkt, &addr)
				continue
			}
			e.nat.Put(key, &NATEntry{
				OrigDstIP:   info.DstIP,
				OrigDstPort: info.DstPort,
				PID:         pid,
				ProcName:    pinfo.Name,
				ProcPath:    pinfo.Path,
				RuleName:    match.RuleName,
				ProxyKey:    match.ProxyKey,
				Proxy:       *match.Proxy,
			})
			ReflectForward(pkt, info, e.redirectPort)
			addr.SetOutbound(false)
			windivert.CalcChecksums(pkt, &addr, 0)
			e.sendNetPacket(pkt, &addr)
		}
	}
}

func (e *Engine) runAcceptLoop(ctx context.Context, ln net.Listener) {
	defer e.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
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
	clientIP := localTCP.AddrPort().Addr().Unmap()
	clientPort := remoteTCP.AddrPort().Port()
	key := NATKey{ClientIP: clientIP, ClientPort: clientPort}

	entry, ok := e.nat.Get(key)
	if !ok {
		return
	}
	e.nat.MarkActive(key)
	defer e.nat.MarkInactiveClosed(key)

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

	if entry.OrigDstPort == 53 && (cfg.ShouldProxyDNSForProxy() || cfg.EffectiveSystemDNSMode() != config.SystemDNSOff) {
		if cfg.IsDoHUpstream() {
			e.handleTCPDNSToDoH(ctx, cfg, entry, clientConn)
			return
		}
		// Redirect TCP:53 DNS connections directly to the configured remote DNS upstream
		// without waiting for TLS/HTTP SNI sniffing.
		targetHost, targetPort = cfg.EffectiveDNSUpstream()
		sniffTag = "DNS/TCP"
	} else if cfg.SniffSNI {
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
			e.store.EndProxied(connID, nil)
		}
		return
	}
	defer func() {
		e.untrackConn(upConn)
		_ = upConn.Close()
	}()

	e.relayBidirectional(streamConn, upConn, connID)
	if e.store != nil {
		e.store.EndProxied(connID, nil)
	}
}

// handleTCPDNSToDoH bridges RFC 1035 TCP:53 framing over DoH (port 443) so even TCP DNS fallbacks
// bypass upstream proxies that hijack port 53.
func (e *Engine) handleTCPDNSToDoH(ctx context.Context, cfg *config.Config, entry *NATEntry, clientConn net.Conn) {
	dohURL := cfg.EffectiveDoHURL()
	dnsHost, dnsPort := cfg.EffectiveDNSUpstream()
	client := e.dohPool.ClientFor(entry.Proxy)

	for {
		_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		var lenBuf [2]byte
		if _, err := io.ReadFull(clientConn, lenBuf[:]); err != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if qLen < 12 || qLen > 65535 {
			return
		}
		query := make([]byte, qLen)
		if _, err := io.ReadFull(clientConn, query); err != nil {
			return
		}

		resp, err := QueryDNSOverDoH(ctx, client, dohURL, query, 5*time.Second)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[ERROR]  %-22s (PID %-5d) -> TCP-DNS via DoH (%s) failed: %v",
					entry.ProcName, entry.PID, net.JoinHostPort(dnsHost, strconv.Itoa(int(dnsPort))), err)
			}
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

func (e *Engine) relayBidirectional(client, up net.Conn, connID uint64) {
	e.relayBidirectionalWithTimeouts(client, up, connID, defaultRelayHalfCloseTimeout, defaultRelayIdleTimeout)
}

func (e *Engine) relayBidirectionalWithTimeouts(client, up net.Conn, connID uint64, halfCloseTimeout, idleTimeout time.Duration) {
	var (
		wg           sync.WaitGroup
		lastActivity atomic.Int64
		halfClosed   atomic.Bool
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
				if now.Sub(v.Timestamp) > 3*time.Minute {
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
