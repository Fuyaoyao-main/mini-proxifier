package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/windivert"
)

// fakePacketHandle simulates a WinDivert SOCKET or NETWORK handle for deterministic engine tests.
type fakePacketHandle struct {
	mu          sync.Mutex
	closed      bool
	recvCh      chan fakePkt
	sentPkts    [][]byte
	sendErr     error
	recvErr     error
	closeCh     chan struct{}
	closeOnce   sync.Once
	recvStarted chan struct{}
	startOnce   sync.Once
}

type fakePkt struct {
	data []byte
	addr windivert.Address
	err  error
}

func newFakePacketHandle() *fakePacketHandle {
	return &fakePacketHandle{
		recvCh:      make(chan fakePkt, 32),
		closeCh:     make(chan struct{}),
		recvStarted: make(chan struct{}),
	}
}

func (f *fakePacketHandle) SetParam(windivert.Param, uint64) error { return nil }

func (f *fakePacketHandle) Recv(buf []byte, addr *windivert.Address) (int, error) {
	f.startOnce.Do(func() { close(f.recvStarted) })
	select {
	case <-f.closeCh:
		return 0, errors.New("handle closed")
	case item := <-f.recvCh:
		if item.err != nil {
			return 0, item.err
		}
		if addr != nil {
			*addr = item.addr
		}
		n := copy(buf, item.data)
		return n, nil
	}
}

func (f *fakePacketHandle) Send(pkt []byte, _ *windivert.Address) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sendErr != nil {
		return 0, f.sendErr
	}
	cp := append([]byte(nil), pkt...)
	f.sentPkts = append(f.sentPkts, cp)
	return len(pkt), nil
}

func (f *fakePacketHandle) Shutdown(windivert.ShutdownHow) error {
	f.closeOnce.Do(func() { close(f.closeCh) })
	return nil
}

func (f *fakePacketHandle) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	f.closeOnce.Do(func() { close(f.closeCh) })
	return nil
}

type fakeDriver struct {
	mu          sync.Mutex
	openFilters []string
	sockHandle  *fakePacketHandle
	netHandle   *fakePacketHandle
}

func (d *fakeDriver) Init() error { return nil }
func (d *fakeDriver) Open(filter string, layer windivert.Layer, _ int16, _ uint64) (windivert.PacketHandle, error) {
	d.mu.Lock()
	d.openFilters = append(d.openFilters, filter)
	d.mu.Unlock()
	if layer == windivert.LayerSocket {
		return d.sockHandle, nil
	}
	return d.netHandle, nil
}
func (d *fakeDriver) CalcChecksums([]byte, *windivert.Address, uint64) bool { return true }

func TestEngineNonBlockingUpstreamProbeAndImmediateStop(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.RedirectPort = 0 // OS picks ephemeral port
	cfg.Proxies = map[string]config.ProxyConfig{
		"p1": {Type: "socks5", Address: "198.51.100.1:7890"},
		"p2": {Type: "socks5", Address: "198.51.100.1:7890"}, // duplicate address -> must dedupe
		"p3": {Type: "socks5", Address: "198.51.100.2:7890"},
	}
	cfg.Rules = []config.Rule{
		{Name: "R1", Processes: []string{"a.exe"}, Action: config.ActionProxy, Proxy: "p1"},
		{Name: "R2", Processes: []string{"b.exe"}, Action: config.ActionProxy, Proxy: "p2"},
		{Name: "R3", Processes: []string{"c.exe"}, Action: config.ActionProxy, Proxy: "p3"},
	}

	drv := &fakeDriver{
		sockHandle: newFakePacketHandle(),
		netHandle:  newFakePacketHandle(),
	}
	eng := New(cfg)
	eng.driver = drv

	var probeCalls atomic.Int32
	probeStarted := make(chan struct{}, 4)
	eng.dialProbeFn = func(ctx context.Context, addr string, timeout time.Duration) error {
		probeCalls.Add(1)
		probeStarted <- struct{}{}
		// Block forever unless ctx is canceled!
		<-ctx.Done()
		return ctx.Err()
	}

	readyCh := make(chan ReadyInfo, 1)
	eng.SetOnReady(func(info ReadyInfo) { readyCh <- info })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(ctx) }()

	// Engine MUST reach Ready and consume a direct packet immediately even though all upstream probes are blocked.
	select {
	case <-readyCh:
	case <-time.After(time.Second):
		t.Fatal("Engine.Run blocked on upstream probes instead of becoming ready immediately")
	}

	// Send a simulated direct non-SYN TCP packet and confirm it is re-injected while probes are still blocked.
	pkt := buildIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{93, 184, 216, 34}, 40000, 80, TCPFlagACK)
	drv.netHandle.recvCh <- fakePkt{data: pkt}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		drv.netHandle.mu.Lock()
		n := len(drv.netHandle.sentPkts)
		drv.netHandle.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	drv.netHandle.mu.Lock()
	sent := len(drv.netHandle.sentPkts)
	drv.netHandle.mu.Unlock()
	if sent == 0 {
		t.Fatal("direct packet was not processed while upstream probes were blocked")
	}

	// Wait for the 2 deduplicated async probes to start, then ensure no 3rd duplicate probe fires.
	for i := 0; i < 2; i++ {
		select {
		case <-probeStarted:
		case <-time.After(time.Second):
			t.Fatalf("expected 2 deduplicated upstream probes to launch, saw %d", probeCalls.Load())
		}
	}
	time.Sleep(30 * time.Millisecond)
	if got := probeCalls.Load(); got != 2 {
		t.Fatalf("expected 2 deduplicated upstream probes, got %d", got)
	}

	// Canceling ctx must stop Engine.Run promptly without waiting for probes to time out.
	stopStart := time.Now()
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("expected nil on normal stop, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Engine.Run did not stop promptly when upstream probes were blocked")
	}
	if time.Since(stopStart) > 500*time.Millisecond {
		t.Fatalf("stop took too long: %v", time.Since(stopStart))
	}
}

func TestEngineFatalRecvLoopTearsDownAndReportsError(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.RedirectPort = 0

	drv := &fakeDriver{
		sockHandle: newFakePacketHandle(),
		netHandle:  newFakePacketHandle(),
	}
	eng := New(cfg)
	eng.driver = drv
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return nil }

	readyCh := make(chan ReadyInfo, 1)
	eng.SetOnReady(func(info ReadyInfo) { readyCh <- info })

	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(context.Background()) }()

	<-readyCh

	// Inject fatal recv failure into NETWORK loop.
	drv.netHandle.recvCh <- fakePkt{err: errors.New("driver handle invalidated")}

	select {
	case err := <-runDone:
		if err == nil || !strings.Contains(err.Error(), "driver handle invalidated") {
			t.Fatalf("expected fatal recv error to propagate, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Engine.Run remained running after fatal NETWORK recv loop error")
	}

	drv.netHandle.mu.Lock()
	closed := drv.netHandle.closed
	drv.netHandle.mu.Unlock()
	if !closed {
		t.Fatal("WinDivert NETWORK handle was not closed after fatal loop error")
	}
}

func TestEngineSendFailureCountedAndIPv6ListenerFailureNarrowsFilter(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.RedirectPort = 0

	drv := &fakeDriver{
		sockHandle: newFakePacketHandle(),
		netHandle:  newFakePacketHandle(),
	}
	drv.netHandle.sendErr = errors.New("simulated send failure")

	eng := New(cfg)
	eng.driver = drv
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return nil }
	eng.listenFn = func(network, address string) (net.Listener, error) {
		if network == "tcp6" {
			return nil, errors.New("ipv6 disabled on host")
		}
		return net.Listen(network, address)
	}

	readyCh := make(chan ReadyInfo, 1)
	eng.SetOnReady(func(info ReadyInfo) { readyCh <- info })

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- eng.Run(ctx) }()

	info := <-readyCh
	if info.IPv6Supported || info.IPv6Warning == "" {
		t.Fatalf("expected IPv6Supported=false with warning, got %+v", info)
	}

	// Verify WinDivert NETWORK filter was narrowed to IPv4-only ("ip and (tcp or udp)").
	drv.mu.Lock()
	netFilter := drv.openFilters[len(drv.openFilters)-1]
	drv.mu.Unlock()
	if !strings.Contains(netFilter, " and ip and ") {
		t.Fatalf("expected IPv4-only WinDivert filter when tcp6 listener failed, got %q", netFilter)
	}

	// Trigger a packet send failure and verify it is counted in Health().
	pkt := buildIPv4TCP([4]byte{192, 168, 1, 10}, [4]byte{93, 184, 216, 34}, 40001, 80, TCPFlagACK)
	drv.netHandle.recvCh <- fakePkt{data: pkt}

	deadline := time.Now().Add(time.Second)
	for eng.Health().SendErrors == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	h := eng.Health()
	if h.SendErrors == 0 || !strings.Contains(h.LastSendError, "simulated send failure") {
		t.Fatalf("expected send error to be recorded in Health(), got %+v", h)
	}

	cancel()
	<-runDone

	// StrictDualStack mode must reject startup when tcp6 fails.
	cfgStrict := config.DefaultConfig()
	cfgStrict.RedirectPort = 0
	cfgStrict.StrictDualStack = true
	engStrict := New(cfgStrict)
	engStrict.driver = drv
	engStrict.listenFn = eng.listenFn
	if err := engStrict.Run(context.Background()); err == nil {
		t.Fatal("expected StrictDualStack mode to reject startup when tcp6 listener fails")
	}
}

func TestExplicitBlockPrecedenceAndUnresolvedOwnerPolicy(t *testing.T) {
	off := false
	cfg := config.DefaultConfig()
	cfg.BlockUDPForProxy = &off
	cfg.BlockQUICForProxy = &off
	cfg.Rules = []config.Rule{
		{Name: "BlockApp", Processes: []string{"bad.exe"}, Action: config.ActionBlock},
		{Name: "ProxyApp", Processes: []string{"good.exe"}, Action: config.ActionProxy, Proxy: "local_socks5"},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	uPublic := UDPPacketInfo{
		SrcIP:   netip.MustParseAddr("192.168.1.10"),
		DstIP:   netip.MustParseAddr("8.8.4.4"),
		SrcPort: 50000,
		DstPort: 19302, // WebRTC STUN non-443 UDP
	}
	// Explicit block rule MUST block even when block_udp_for_proxy=false.
	dec := decideUDP(cfg, uPublic, true, 100, false, proc.Info{PID: 100, Name: "bad.exe"}, nil)
	if dec.Kind != udpActionBlock {
		t.Fatalf("explicit block rule was bypassed when block_udp_for_proxy=false: %+v", dec)
	}
	// Proxied process respects block_udp_for_proxy=false -> direct.
	decProxy := decideUDP(cfg, uPublic, true, 101, false, proc.Info{PID: 101, Name: "good.exe"}, nil)
	if decProxy.Kind != udpActionDirect {
		t.Fatalf("expected proxied process UDP direct when block_udp_for_proxy=false, got %+v", decProxy)
	}

	// Unknown owner with unresolved_owner_policy=direct vs block.
	cfg.UnresolvedOwnerPolicy = config.UnresolvedOwnerDirect
	if d := decideUDP(cfg, uPublic, false, 0, false, proc.Info{}, nil); d.Kind != udpActionDirect {
		t.Fatalf("expected direct for unresolved UDP owner under direct policy, got %+v", d)
	}
	cfg.UnresolvedOwnerPolicy = config.UnresolvedOwnerBlock
	if d := decideUDP(cfg, uPublic, false, 0, false, proc.Info{}, nil); d.Kind != udpActionBlock {
		t.Fatalf("expected block for unresolved UDP owner under block policy, got %+v", d)
	}

	tcpInfo := PacketInfo{
		SrcIP:   netip.MustParseAddr("192.168.1.10"),
		DstIP:   netip.MustParseAddr("93.184.216.34"),
		SrcPort: 50001,
		DstPort: 443,
	}
	if d := decideTCP(cfg, tcpInfo, false, 0, false, proc.Info{}); d.Action != config.ActionBlock {
		t.Fatalf("expected block for unresolved TCP owner under block policy, got %+v", d)
	}
}

func TestNATGenerationTokenPreventsPortReuseCorruption(t *testing.T) {
	nat := NewNATTable()
	key := NATKey{ClientIP: netip.MustParseAddr("192.168.1.10"), ClientPort: 55000}
	dstA := netip.MustParseAddr("93.184.216.34")
	dstB := netip.MustParseAddr("198.51.100.42")

	// 1. Old connection claims key (gen1) for dstA.
	gen1 := nat.Put(key, NATEntry{OrigDstIP: dstA, OrigDstPort: 443, ProcName: "old.exe"})
	snap1, ok := nat.Claim(key, dstA)
	if !ok || snap1.Gen != gen1 {
		t.Fatalf("old claim failed: ok=%v snap=%+v", ok, snap1)
	}

	// Claim with mismatched OrigDstIP must be rejected.
	if _, ok := nat.Claim(key, dstB); ok {
		t.Fatal("Claim accepted mismatched OrigDstIP")
	}
	// Reverse lookup with mismatched OrigDstIP must be rejected.
	if _, ok := nat.LookupReverse(key.ClientIP, key.ClientPort, dstB, false); ok {
		t.Fatal("LookupReverse accepted mismatched OrigDstIP")
	}

	// 2. Concurrent flow sharing ClientIP:ClientPort to distinct destination dstB coexists without clobbering dstA.
	gen2 := nat.Put(key, NATEntry{OrigDstIP: dstB, OrigDstPort: 8443, ProcName: "new.exe"})
	snap2, ok := nat.Claim(key, dstB)
	if !ok || snap2.Gen != gen2 || gen2 == gen1 {
		t.Fatalf("new claim failed: ok=%v gen1=%d gen2=%d", ok, gen1, gen2)
	}
	if revA, ok := nat.LookupReverse(key.ClientIP, key.ClientPort, dstA, false); !ok || !revA.Active || revA.Gen != gen1 {
		t.Fatalf("active dstA entry was overwritten by dstB: ok=%v rev=%+v", ok, revA)
	}

	// 3. Closing gen1 releases ONLY dstA while leaving active dstB untouched.
	if !nat.MarkInactiveClosed(key, gen1) {
		t.Fatal("expected MarkInactiveClosed(gen1) to release dstA")
	}
	curB, ok := nat.GetSnapshotForDest(key, dstB)
	if !ok || !curB.Active || curB.Gen != gen2 || curB.OrigDstIP != dstB {
		t.Fatalf("gen2 entry was corrupted by closing gen1: %+v", curB)
	}

	// 4. Reusing (key, dstA) after gen1 became inactive creates gen3; delayed stale gen1 release MUST fail.
	gen3 := nat.Put(key, NATEntry{OrigDstIP: dstA, OrigDstPort: 9443, ProcName: "reused.exe"})
	if _, ok := nat.Claim(key, dstA); !ok || gen3 <= gen2 {
		t.Fatalf("reused dstA claim failed: gen3=%d gen2=%d", gen3, gen2)
	}
	if nat.MarkInactiveClosed(key, gen1) {
		t.Fatal("stale gen1 MarkInactiveClosed unexpectedly succeeded against gen3")
	}
	curA, ok := nat.GetSnapshotForDest(key, dstA)
	if !ok || !curA.Active || curA.Gen != gen3 || curA.OrigDstPort != 9443 {
		t.Fatalf("gen3 entry was corrupted by stale gen1 close: %+v", curA)
	}
}

func TestTCPDNSSplitMixedLocalAndExternalOnSameConnection(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SystemDNSMode = config.SystemDNSSplit
	cfg.DNSUpstream = "https://resolver.test/dns-query"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	eng := New(cfg)

	var directSeen []string
	var remoteSeen []string

	// Mock direct local TCP DNS server (handles router.lan).
	directLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directLn.Close()
	go func() {
		for {
			c, err := directLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				meta, _ := ParseDNSQueryMeta(q)
				directSeen = append(directSeen, meta.QName)
				resp := append([]byte(nil), q...)
				resp[2], resp[3] = 0x81, 0x80
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = conn.Write(out)
			}(c)
		}
	}()

	// Mock remote DoH client (must ONLY see external.test, NEVER router.lan).
	mockDoH := &http.Client{Transport: reviewCustomTransport{fn: func(req *http.Request) (*http.Response, error) {
		q, _ := io.ReadAll(req.Body)
		meta, _ := ParseDNSQueryMeta(q)
		remoteSeen = append(remoteSeen, meta.QName)
		resp := append([]byte(nil), q...)
		resp[2], resp[3] = 0x81, 0x80
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
			Body:       io.NopCloser(bytes.NewReader(resp)),
		}, nil
	}}}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	entry := NATEntry{
		OrigDstIP:   netip.MustParseAddr("192.168.1.1"),
		OrigDstPort: 53,
		ProcName:    "svchost.exe",
		IsSystemDNS: true,
		ProxyKey:    "local_socks5",
		Proxy:       cfg.Proxies["local_socks5"],
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.serveTCPDNSStream(context.Background(), cfg, entry, server, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", directLn.Addr().String())
		}, nil, mockDoH)
	}()

	sendTCPQuery := func(txID uint16, name string) {
		t.Helper()
		q := buildTestDNSQuery(txID, name, 1)
		frame := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(q)))
		copy(frame[2:], q)
		if _, err := client.Write(frame); err != nil {
			t.Fatalf("write query %s: %v", name, err)
		}
		var lb [2]byte
		if _, err := io.ReadFull(client, lb[:]); err != nil {
			t.Fatalf("read reply len %s: %v", name, err)
		}
		resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(client, resp); err != nil {
			t.Fatalf("read reply body %s: %v", name, err)
		}
		if binary.BigEndian.Uint16(resp[0:2]) != txID {
			t.Fatalf("txid mismatch for %s", name)
		}
	}

	// Send both a private LAN name and an external name over the SAME TCP:53 connection!
	sendTCPQuery(0x1001, "router.lan")
	sendTCPQuery(0x1002, "external.example.test")
	_ = client.Close()
	<-done

	if len(directSeen) != 1 || directSeen[0] != "router.lan" {
		t.Fatalf("expected direct DNS to receive only router.lan, got %v", directSeen)
	}
	if len(remoteSeen) != 1 || remoteSeen[0] != "external.example.test" {
		t.Fatalf("expected remote DoH to receive only external.example.test (never router.lan), got %v", remoteSeen)
	}
}

type delayedNetOpenDriver struct {
	*fakeDriver
	eng *Engine
}

func (d *delayedNetOpenDriver) Open(filter string, layer windivert.Layer, priority int16, flags uint64) (windivert.PacketHandle, error) {
	if layer == windivert.LayerNetwork {
		deadline := time.Now().Add(time.Second)
		for d.eng.getFatalErr() == nil && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
	return d.fakeDriver.Open(filter, layer, priority, flags)
}

func TestEngineDoesNotFireOnReadyAfterEarlyFatalLoopError(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DisableSystemProxy = false
	cfg.StrictDualStack = false
	cfg.RedirectPort = 0
	cfg.Rules = nil
	cfg.Proxies = nil

	eng := New(cfg)
	drv := &fakeDriver{
		sockHandle: newFakePacketHandle(),
		netHandle:  newFakePacketHandle(),
	}
	drv.sockHandle.recvCh <- fakePkt{err: errors.New("early socket recv failure")}
	eng.driver = &delayedNetOpenDriver{fakeDriver: drv, eng: eng}
	eng.dialProbeFn = func(context.Context, string, time.Duration) error { return nil }
	eng.listenFn = func(network, addr string) (net.Listener, error) {
		if network == "tcp6" {
			return nil, errors.New("mock ipv4 only")
		}
		return net.Listen("tcp4", "127.0.0.1:0")
	}

	readyFired := false
	eng.SetOnReady(func(ReadyInfo) {
		readyFired = true
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := eng.Run(ctx)
	if err == nil || eng.getFatalErr() == nil {
		t.Fatalf("expected early fatal error, got err=%v fatal=%v", err, eng.getFatalErr())
	}
	if readyFired {
		t.Fatal("onReady fired despite an already recorded fatal loop error")
	}
}

func TestNATMatchForwardPreservesActiveMappingForOtherDestination(t *testing.T) {
	table := NewNATTable()
	key := NATKey{ClientIP: netip.MustParseAddr("192.0.2.1"), ClientPort: 51000}
	dst1 := netip.MustParseAddr("198.51.100.1")
	dst2 := netip.MustParseAddr("198.51.100.2")

	gen := table.Put(key, NATEntry{OrigDstIP: dst1, OrigDstPort: 443})
	if _, ok := table.Claim(key, dst1); !ok {
		t.Fatal("Claim failed")
	}

	matched, evicted := table.MatchForward(key, dst2, 443, true, false)
	if matched || evicted {
		t.Fatalf("expected matched=false evicted=false for SYN to other destination, got matched=%v evicted=%v", matched, evicted)
	}
	snap, ok := table.GetSnapshot(key)
	if !ok || !snap.Active || snap.Gen != gen || snap.OrigDstIP != dst1 {
		t.Fatalf("active mapping was damaged by unclassified SYN to another destination: ok=%v snap=%+v", ok, snap)
	}
}

func TestTCPDNSStreamHotReloadRefreshesProxyAndIsolatesCache(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DNSUpstream = "192.0.2.53:53"
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	eng := New(cfg)

	dialedAddrs := make(chan string, 4)
	dialProxy := func(ctx context.Context, p config.ProxyConfig, _ string, _ uint16) (net.Conn, error) {
		dialedAddrs <- p.Address
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(2 * time.Second))
			var lb [2]byte
			if _, err := io.ReadFull(b, lb[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(b, q); err != nil {
				return
			}
			resp := reviewAnswer(30)
			copy(resp[:2], q[:2])
			binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
			_, _ = b.Write(append(lb[:], resp...))
		}()
		return a, nil
	}

	client, server := net.Pipe()
	done := make(chan struct{})
	defer func() {
		_ = client.Close()
		_ = server.Close()
		<-done
	}()

	entry := NATEntry{
		ProxyKey:    "local_socks5",
		Proxy:       cfg.Proxies["local_socks5"],
		OrigDstPort: 53,
	}
	go func() {
		defer close(done)
		eng.serveTCPDNSStream(context.Background(), cfg, entry, server, nil, dialProxy, nil)
	}()

	exchange := func(id uint16) []byte {
		t.Helper()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		q := buildTestDNSQuery(id, "example.test", 1)
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		if _, err := client.Write(append(frame, q...)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, frame); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, binary.BigEndian.Uint16(frame))
		if _, err := io.ReadFull(client, resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	exchange(101)
	firstAddr := <-dialedAddrs
	if firstAddr != "127.0.0.1:7890" {
		t.Fatalf("first dial addr = %q, want 127.0.0.1:7890", firstAddr)
	}

	// Hot-reload local_socks5 to a new proxy endpoint.
	next := cfg.Clone()
	p := next.Proxies["local_socks5"]
	p.Address = "192.0.2.99:8888"
	next.Proxies["local_socks5"] = p
	if err := eng.ReloadConfig(next); err != nil {
		t.Fatal(err)
	}

	// Next query on the SAME persistent TCP:53 stream must dial the NEW proxy address.
	exchange(102)
	secondAddr := <-dialedAddrs
	if secondAddr != "192.0.2.99:8888" {
		t.Fatalf("post-reload dial addr = %q, want 192.0.2.99:8888", secondAddr)
	}
}
