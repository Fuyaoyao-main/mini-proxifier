package app

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/engine"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/sysproxy"
	"mini-proxifier/internal/telemetry"
	"mini-proxifier/internal/windivert"
)

const AppVersion = "0.4.1"

type Status struct {
	Version              string            `json:"version"`
	PID                  int               `json:"pid"`
	IsAdmin              bool              `json:"is_admin"`
	EngineRunning        bool              `json:"engine_running"`
	EngineError          string            `json:"engine_error,omitempty"`
	StartedAt            int64             `json:"started_at,omitempty"`
	ConfigPath           string            `json:"config_path"`
	LogPath              string            `json:"log_path"`
	WinDivertReady       bool              `json:"windivert_ready"`
	ActiveRedirectPt     uint16            `json:"active_redirect_port,omitempty"`
	SysProxyEnabled      bool              `json:"sys_proxy_enabled"`
	SysProxyServer       string            `json:"sys_proxy_server,omitempty"`
	SysProxyGuardActive  bool              `json:"sys_proxy_guard_active"`
	SysProxySuppressed   int64             `json:"sys_proxy_suppressed"`
	ConfigVersion        uint64            `json:"config_version"`
	Summary              telemetry.Summary `json:"summary"`
}

// Manager coordinates config persistence, telemetry, and Engine start/stop/hot-reload.
type Manager struct {
	cfgPath string
	logPath string
	exeDir  string
	store   *telemetry.Store

	mu               sync.RWMutex
	cfg              *config.Config
	eng              *engine.Engine
	running          bool
	lastErr          string
	startedAt        int64
	activeRedirectPt uint16
	cancel           context.CancelFunc
	doneCh           chan struct{}
	configVersion    atomic.Uint64

	onStateChange func()
}

func NewManager(cfgPath, logPath string, store *telemetry.Store) (*Manager, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if os.IsNotExist(err) || !fileExists(cfgPath) {
			cfg = config.DefaultConfig()
			_ = config.Save(cfgPath, cfg)
		} else {
			return nil, err
		}
	}
	exeDir := filepath.Dir(cfgPath)
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	mgr := &Manager{
		cfgPath: cfgPath,
		logPath: logPath,
		exeDir:  exeDir,
		store:   store,
		cfg:     cfg,
	}
	mgr.configVersion.Store(1)
	return mgr, nil
}

func (m *Manager) SetOnStateChange(fn func()) {
	m.mu.Lock()
	m.onStateChange = fn
	m.mu.Unlock()
}

func (m *Manager) notifyChange() {
	m.mu.RLock()
	fn := m.onStateChange
	m.mu.RUnlock()
	if fn != nil {
		go fn()
	}
}

func (m *Manager) Store() *telemetry.Store {
	return m.store
}

func (m *Manager) Config() *config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Clone()
}

func (m *Manager) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

func (m *Manager) SaveAndApplyConfig(newCfg *config.Config) error {
	if err := config.Save(m.cfgPath, newCfg); err != nil {
		return err
	}
	loaded, err := config.Load(m.cfgPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = loaded
	eng := m.eng
	running := m.running
	m.mu.Unlock()
	m.configVersion.Add(1)

	if running && eng != nil {
		eng.ReloadConfig(loaded)
	} else {
		log.Printf("[INFO]  Configuration saved to %s", m.cfgPath)
	}
	m.notifyChange()
	return nil
}

func (m *Manager) StartEngine() error {
	if !proc.IsAdmin() {
		return fmt.Errorf("需要管理员权限才能加载 WinDivert 驱动，请点击右上角「以管理员身份重启」")
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil
	}
	cfg := m.cfg.Clone()
	ctx, cancel := context.WithCancel(context.Background())
	eng := engine.NewWithCallbacks(cfg, m.store, m.notifyChange)
	doneCh := make(chan struct{})
	m.eng = eng
	m.cancel = cancel
	m.doneCh = doneCh
	m.running = true
	m.lastErr = ""
	m.startedAt = time.Now().UnixMilli()
	m.activeRedirectPt = cfg.RedirectPort
	m.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		err := eng.Run(ctx)
		m.mu.Lock()
		m.running = false
		m.eng = nil
		m.cancel = nil
		m.activeRedirectPt = 0
		if err != nil {
			m.lastErr = err.Error()
			log.Printf("[ERROR] Engine stopped with error: %v", err)
		}
		close(doneCh)
		m.mu.Unlock()
		errCh <- err
		m.notifyChange()
	}()

	// Wait briefly to catch immediate startup failures (port in use, missing WinDivert64.sys, etc.).
	select {
	case err := <-errCh:
		if err != nil {
			return err
		}
	case <-time.After(350 * time.Millisecond):
	}
	m.notifyChange()
	return nil
}

func (m *Manager) StopEngine() error {
	m.mu.Lock()
	cancel := m.cancel
	doneCh := m.doneCh
	running := m.running
	m.mu.Unlock()

	if !running || cancel == nil {
		return nil
	}
	cancel()
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("停止拦截引擎超时，部分连接未能及时释放，可尝试「立即清理驱动」")
		}
	}
	m.notifyChange()
	return nil
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	running := m.running
	lastErr := m.lastErr
	startedAt := m.startedAt
	activePort := m.activeRedirectPt
	eng := m.eng
	m.mu.RUnlock()

	dllOK := fileExists(filepath.Join(m.exeDir, "WinDivert.dll"))
	sysOK := fileExists(filepath.Join(m.exeDir, "WinDivert64.sys"))
	spState, _ := sysproxy.Query()

	guardActive := false
	var suppressed int64
	if eng != nil {
		guardActive = eng.SysProxyGuardActive()
		suppressed = eng.SysProxySuppressedCount()
	}

	return Status{
		Version:             AppVersion,
		PID:                 os.Getpid(),
		IsAdmin:             proc.IsAdmin(),
		EngineRunning:       running,
		EngineError:         lastErr,
		StartedAt:           startedAt,
		ConfigPath:          m.cfgPath,
		LogPath:             m.logPath,
		WinDivertReady:      dllOK && sysOK,
		ActiveRedirectPt:    activePort,
		SysProxyEnabled:     spState.Enabled,
		SysProxyServer:      spState.Server,
		SysProxyGuardActive: guardActive,
		SysProxySuppressed:  suppressed,
		ConfigVersion:       m.configVersion.Load(),
		Summary:             m.store.Summary(),
	}
}

// EmergencyCleanup stops the engine and removes any lingering WinDivert driver service.
func (m *Manager) EmergencyCleanup() string {
	_ = m.StopEngine()
	if err := windivert.UnloadDriver(); err != nil {
		log.Printf("[WARN]  Emergency WinDivert cleanup: %v", err)
		return err.Error()
	}
	log.Printf("[WARN]  Emergency WinDivert cleanup executed: driver unloaded cleanly")
	return "WinDivert kernel driver stopped and unregistered cleanly."
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
