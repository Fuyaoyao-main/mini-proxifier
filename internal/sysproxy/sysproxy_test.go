package sysproxy

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestQueryDoesNotFail(t *testing.T) {
	st, err := Query()
	if err != nil {
		t.Fatalf("Query() failed: %v", err)
	}
	t.Logf("Current Windows system proxy: enabled=%v server=%q pac=%q", st.Enabled, st.Server, st.AutoConfigURL)
}

type fakeRegOps struct {
	mu           sync.Mutex
	state        State
	queryErr     error
	setErr       error
	openErr      error
	armErr       error
	rearmErr     error
	armCount     int
	setCalls     []bool
	hangStop     bool
	notifyCh     chan struct{}
	stopCh       chan struct{}
	sessionOpen  bool
}

func newFakeRegOps(initial State) *fakeRegOps {
	return &fakeRegOps{
		state:    initial,
		notifyCh: make(chan struct{}, 8),
		stopCh:   make(chan struct{}),
	}
}

func (f *fakeRegOps) Query() (State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queryErr != nil {
		return State{}, f.queryErr
	}
	return f.state, nil
}

func (f *fakeRegOps) SetEnabled(en bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return f.setErr
	}
	f.setCalls = append(f.setCalls, en)
	f.state.Enabled = en
	return nil
}

func (f *fakeRegOps) OpenNotify() (notifySession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return nil, f.openErr
	}
	f.stopCh = make(chan struct{})
	f.sessionOpen = true
	return &fakeNotifySession{parent: f, stopCh: f.stopCh}, nil
}

type fakeNotifySession struct {
	parent *fakeRegOps
	stopCh chan struct{}
	once   sync.Once
}

func (s *fakeNotifySession) Arm() error {
	s.parent.mu.Lock()
	defer s.parent.mu.Unlock()
	s.parent.armCount++
	if s.parent.armCount == 1 && s.parent.armErr != nil {
		return s.parent.armErr
	}
	if s.parent.armCount > 1 && s.parent.rearmErr != nil {
		return s.parent.rearmErr
	}
	return nil
}

func (s *fakeNotifySession) Wait() (bool, bool, error) {
	select {
	case <-s.parent.notifyCh:
		return true, false, nil
	case <-s.stopCh:
		if s.parent.hangStop {
			time.Sleep(200 * time.Millisecond)
		}
		return false, true, nil
	}
}

func (s *fakeNotifySession) SignalStop() {
	s.once.Do(func() {
		close(s.stopCh)
	})
}

func (s *fakeNotifySession) Close() {
	s.parent.mu.Lock()
	s.parent.sessionOpen = false
	s.parent.mu.Unlock()
}

func TestGuardDoesNotMutateRegistryWhenNotifyOpenFails(t *testing.T) {
	ops := newFakeRegOps(State{Enabled: true, Server: "127.0.0.1:7890"})
	ops.openErr = errors.New("access denied on KEY_NOTIFY")
	g := newGuardWithOps(ops, nil, 0, 50*time.Millisecond)

	if err := g.Start(true); err == nil {
		t.Fatal("expected Start error when OpenNotify fails")
	}
	if !ops.state.Enabled || len(ops.setCalls) != 0 {
		t.Fatalf("registry was mutated before watcher succeeded: enabled=%v setCalls=%v", ops.state.Enabled, ops.setCalls)
	}
	if g.IsActive() {
		t.Fatal("guard should not be active after OpenNotify failure")
	}
}

func TestGuardDoesNotMutateRegistryWhenInitialArmFails(t *testing.T) {
	ops := newFakeRegOps(State{Enabled: true, Server: "127.0.0.1:7890"})
	ops.armErr = errors.New("RegNotifyChangeKeyValue error 5")
	g := newGuardWithOps(ops, nil, 0, 50*time.Millisecond)

	if err := g.Start(true); err == nil {
		t.Fatal("expected Start error when initial Arm fails")
	}
	if !ops.state.Enabled || len(ops.setCalls) != 0 {
		t.Fatalf("registry was mutated before initial Arm succeeded")
	}
	if g.IsActive() {
		t.Fatal("guard should not report active after initial Arm failure")
	}
}

func TestGuardWatcherCrashClearsActiveButStillRestoresOnStop(t *testing.T) {
	ops := newFakeRegOps(State{Enabled: true, Server: "127.0.0.1:7890"})
	ops.rearmErr = errors.New("re-arm failed")
	g := newGuardWithOps(ops, nil, 0, 100*time.Millisecond)

	if err := g.Start(true); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if ops.state.Enabled {
		t.Fatal("expected ProxyEnable disabled")
	}

	// Trigger one registry notification so watchLoop attempts re-arm and fails.
	ops.notifyCh <- struct{}{}
	deadline := time.Now().Add(time.Second)
	for g.IsActive() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if g.IsActive() {
		t.Fatal("guard still reported active after watcher exited")
	}
	if !g.HasPendingRestore() {
		t.Fatal("restore responsibility was lost when watcher died")
	}

	res := g.Stop()
	if !res.Restored || !ops.state.Enabled {
		t.Fatalf("Stop failed to restore ProxyEnable after watcher death: res=%+v enabled=%v", res, ops.state.Enabled)
	}
}

func TestGuardStopDetectsExternalProxyServerConflict(t *testing.T) {
	ops := newFakeRegOps(State{Enabled: true, Server: "127.0.0.1:7890"})
	g := newGuardWithOps(ops, nil, 0, 100*time.Millisecond)

	if err := g.Start(true); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	// External app changed ProxyServer while guarded.
	ops.mu.Lock()
	ops.state.Server = "127.0.0.1:10809"
	ops.mu.Unlock()

	res := g.Stop()
	if !res.Conflict || res.Restored {
		t.Fatalf("expected conflict without blind re-enable, got %+v", res)
	}
	if ops.state.Enabled {
		t.Fatal("guard blindly enabled a changed ProxyServer")
	}
}

func TestGuardStopReportsWatcherTimeout(t *testing.T) {
	ops := newFakeRegOps(State{Enabled: true, Server: "127.0.0.1:7890"})
	ops.hangStop = true
	g := newGuardWithOps(ops, nil, 0, 20*time.Millisecond)

	if err := g.Start(true); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	res := g.Stop()
	if res.WatcherStopped || res.Error == "" {
		t.Fatalf("expected watcher stop timeout to be reported, got %+v", res)
	}
	if !res.Restored || !ops.state.Enabled {
		t.Fatalf("ProxyEnable should still be restored even if watcher wait timed out: %+v", res)
	}
}
