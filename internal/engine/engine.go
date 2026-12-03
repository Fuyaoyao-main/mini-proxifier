package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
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

type quicLogKey struct {
	PID   uint32
	DstIP netip.Addr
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
	quicLogMu    sync.Mutex
	quicLastLog  map[quicLogKey]time.Time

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
		quicLastLog:  make(map[quicLogKey]time.Time, 64),
		activeConns:  make(map[net.Conn]struct{}, 64),
	}
	e.cfgPtr.Store(cfg.Clone())
	return e
}

// ReloadConfig atomically swaps rules, proxies, SNI, QUIC, and system-proxy takeover settings while running.
func (e *Engine) ReloadConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	cloned := cfg.Clone()
	e.cfgPtr.Store(cloned)
	e.syncSystemProxy(cloned)
	log.Printf("[READY] Rules & proxies hot-reloaded (%d rules, %d proxies, default=%s, sysproxy_takeover=%v, block_quic=%v)",
		len(cloned.Rules), len(cloned.Proxies), cloned.DefaultAction, cloned.DisableSystemProxy, cloned.ShouldBlockQUICForProxy())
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

func (e *Engine) Run(ctx context.Context) error {
	if err := windivert.Init(""); err != nil {
		return err
	}

	cfg := e.currentConfig()
	e.redirectPort = cfg.RedirectPort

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

	// Open WinDivert NETWORK layer for outbound non-loopback TCP and UDP:443 (QUIC) packets only.
	// Inbound downloads, loopback traffic, and non-443 UDP (DNS/games/WebRTC) bypass user-space completely!
	netH, err := windivert.Open("outbound and !loopback and (tcp or (udp and udp.DstPort == 443))", windivert.LayerNetwork, 0, 0)
	if err != nil {
		_ = sockH.Close()
		e.closeListeners()
		return fmt.Errorf("open WinDivert NETWORK layer: %w", err)
	}
	_ = netH.SetParam(windivert.ParamQueueLength, 16384)
	_ = netH.SetParam(windivert.ParamQueueSize, 33554432)
	e.netHandle = netH

	// Activate system proxy takeover guard if configured (and always stop/restore on exit).
	e.syncSystemProxy(cfg)
	defer e.sysGuard.Stop()

	log.Printf("[READY] Mini-Proxifier active | redirect_port=%d | bypass_private=%v | sniff_sni=%v | sysproxy_takeover=%v | block_quic=%v",
		e.redirectPort, cfg.BypassPrivateIPs, cfg.SniffSNI, cfg.DisableSystemProxy, cfg.ShouldBlockQUICForProxy())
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
	go e.runNetworkLoop()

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

func (e *Engine) shutdown() {
	e.closeListeners()
	if e.netHandle != nil {
		_ = e.netHandle.Shutdown(windivert.ShutdownBoth)
		_ = e.netHandle.Close()
	}
	if e.sockHandle != nil {
		_ = e.sockHandle.Shutdown(windivert.ShutdownBoth)
		_ = e.sockHandle.Close()
	}
	if closed := e.closeAllActiveConns(); closed > 0 {
		log.Printf("[STOP]  Closed %d active relayed sockets for clean shutdown.", closed)
	}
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

func (e *Engine) shouldLogQUICDrop(pid uint32, dstIP netip.Addr) bool {
	key := quicLogKey{PID: pid, DstIP: dstIP}
	now := time.Now()
	e.quicLogMu.Lock()
	defer e.quicLogMu.Unlock()
	if last, ok := e.quicLastLog[key]; ok && now.Sub(last) < 10*time.Second {
		return false
	}
	e.quicLastLog[key] = now
	return true
}

func (e *Engine) handleUDP443(pkt []byte, uinfo UDPPacketInfo, addr *windivert.Address) {
	cfg := e.currentConfig()
	if !cfg.ShouldBlockQUICForProxy() {
		_, _ = e.netHandle.Send(pkt, addr)
		return
	}
	if cfg.BypassPrivateIPs && IsPrivateOrSpecial(uinfo.DstIP) {
		_, _ = e.netHandle.Send(pkt, addr)
		return
	}
	pid, found := e.lookupPID(ipProtoUDP, uinfo.IsIPv6, uinfo.SrcIP, uinfo.SrcPort)
	if !found || pid == e.selfPID {
		_, _ = e.netHandle.Send(pkt, addr)
		return
	}

	pinfo := e.resolver.Lookup(pid)
	match := cfg.Match(pinfo.Name, pinfo.Path, uinfo.DstPort)
	if match.Action == config.ActionProxy || match.Action == config.ActionBlock {
		// Drop UDP 443 (QUIC) for proxied/blocked processes so browsers fall back immediately to TCP 443.
		if e.shouldLogQUICDrop(pid, uinfo.DstIP) {
			if e.store != nil {
				e.store.RecordEvent(telemetry.ConnRecord{
					PID:        pid,
					ProcName:   pinfo.Name,
					ProcPath:   pinfo.Path,
					TargetHost: uinfo.DstIP.String(),
					TargetIP:   uinfo.DstIP.String(),
					TargetPort: uinfo.DstPort,
					Protocol:   "QUIC/UDP",
					RuleName:   match.RuleName,
					Action:     "block",
				})
			}
			log.Printf("[BLOCK]  %-22s (PID %-5d) -> %s:%d [QUIC/UDP dropped -> TCP fallback] [%s]",
				pinfo.Name, pid, uinfo.DstIP.String(), uinfo.DstPort, match.RuleName)
		}
		return
	}

	// Direct processes (e.g., Edge) pass through untouched and keep native HTTP/3 (QUIC).
	_, _ = e.netHandle.Send(pkt, addr)
}

func (e *Engine) runNetworkLoop() {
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
			if uinfo, isUDP := ParseUDPPacket(pkt); isUDP && uinfo.DstPort == 443 {
				e.handleUDP443(pkt, uinfo, &addr)
				continue
			}
			_, _ = e.netHandle.Send(pkt, &addr)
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
			_, _ = e.netHandle.Send(pkt, &addr)
			continue
		}

		// Case 2: Already-tracked client outbound stream -> reflect to local redirect listener.
		isPureSYN := (info.TCPFlags&TCPFlagSYN) != 0 && (info.TCPFlags&TCPFlagACK) == 0
		key := NATKey{ClientIP: info.SrcIP, ClientPort: info.SrcPort}
		if entry, exists := e.nat.Get(key); exists {
			if entry.OrigDstIP == info.DstIP && entry.OrigDstPort == info.DstPort && (!isPureSYN || entry.ClosedAt.IsZero()) {
				ReflectForward(pkt, info, e.redirectPort)
				addr.SetOutbound(false)
				windivert.CalcChecksums(pkt, &addr, 0)
				e.nat.Touch(key)
				if info.TCPFlags&(TCPFlagRST|TCPFlagFIN) != 0 {
					e.nat.MarkClosed(key)
				}
				_, _ = e.netHandle.Send(pkt, &addr)
				continue
			}
			if isPureSYN {
				e.nat.Delete(key)
			} else {
				_, _ = e.netHandle.Send(pkt, &addr)
				continue
			}
		}

		// Case 3: New outbound TCP SYN -> check private-IP bypass, process ownership, and rules.
		if !isPureSYN {
			_, _ = e.netHandle.Send(pkt, &addr)
			continue
		}

		cfg := e.currentConfig()
		if cfg.BypassPrivateIPs && IsPrivateOrSpecial(info.DstIP) {
			_, _ = e.netHandle.Send(pkt, &addr)
			continue
		}

		pid, found := e.lookupPID(ipProtoTCP, info.IsIPv6, info.SrcIP, info.SrcPort)
		if !found || pid == e.selfPID {
			_, _ = e.netHandle.Send(pkt, &addr)
			continue
		}

		pinfo := e.resolver.Lookup(pid)
		match := cfg.Match(pinfo.Name, pinfo.Path, info.DstPort)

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
			_, _ = e.netHandle.Send(pkt, &addr)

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
				_, _ = e.netHandle.Send(pkt, &addr)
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
			_, _ = e.netHandle.Send(pkt, &addr)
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
	defer e.nat.MarkClosed(key)

	cfg := e.currentConfig()
	targetHost := entry.OrigDstIP.String()
	sniffTag := "IP"
	streamConn := clientConn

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
			TargetPort: entry.OrigDstPort,
			Protocol:   sniffTag,
			RuleName:   entry.RuleName,
			ProxyKey:   entry.ProxyKey,
			ProxyAddr:  entry.Proxy.Address,
		})
	}

	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(entry.OrigDstPort)))
	log.Printf("[PROXY]  %-22s (PID %-5d) -> %-42s [%s] via %s (%s)",
		entry.ProcName, entry.PID, targetAddr, sniffTag, entry.ProxyKey, entry.Proxy.Address)

	upConn, err := upstream.DialContext(ctx, entry.Proxy, targetHost, entry.OrigDstPort, 12*time.Second)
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
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn, isTx bool) {
		defer wg.Done()
		var w io.Writer = dst
		if e.store != nil && connID != 0 {
			w = &countingWriter{
				w: dst,
				onByte: func(n int64) {
					if isTx {
						e.store.AddBytes(connID, n, 0)
					} else {
						e.store.AddBytes(connID, 0, n)
					}
				},
			}
		}
		_, _ = io.Copy(w, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	go copyDir(up, client, true)
	go copyDir(client, up, false)
	wg.Wait()
}

func (e *Engine) runSweeper(ctx context.Context) {
	defer e.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.nat.Sweep(now, 30*time.Second, 5*time.Minute)
			e.sockMu.Lock()
			for k, v := range e.sockCache {
				if now.Sub(v.Timestamp) > 3*time.Minute {
					delete(e.sockCache, k)
				}
			}
			e.sockMu.Unlock()
			e.quicLogMu.Lock()
			for k, t := range e.quicLastLog {
				if now.Sub(t) > time.Minute {
					delete(e.quicLastLog, k)
				}
			}
			e.quicLogMu.Unlock()
		}
	}
}
