package app

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"mini-proxifier/internal/config"
	"mini-proxifier/internal/engine"
	"mini-proxifier/internal/proc"
	"mini-proxifier/internal/telemetry"
)

const AppVersion = "0.2.0"

type Status struct {
	Version          string            `json:"version"`
	PID              int               `json:"pid"`
	IsAdmin          bool              `json:"is_admin"`
	EngineRunning    bool              `json:"engine_running"`
	EngineError      string            `json:"engine_error,omitempty"`
	StartedAt        int64             `json:"started_at,omitempty"`
	ConfigPath       string            `json:"config_path"`
	LogPath          string            `json:"log_path"`
	WinDivertReady   bool              `json:"windivert_ready"`
	ActiveRedirectPt uint16            `json:"active_redirect_port,omitempty"`
	Summary          telemetry.Summary `json:"summary"`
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
	return &Manager{
		cfgPath: cfgPath,
		logPath: logPath,
		exeDir:  exeDir,
		store:   store,
		cfg:     cfg,
	}, nil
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
	eng := engine.NewWithStore(cfg, m.store)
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

func (m *Manager) StopEngine() {
	m.mu.Lock()
	cancel := m.cancel
	doneCh := m.doneCh
	running := m.running
	m.mu.Unlock()

	if !running || cancel == nil {
		return
	}
	cancel()
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
		}
	}
	m.notifyChange()
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	running := m.running
	lastErr := m.lastErr
	startedAt := m.startedAt
	activePort := m.activeRedirectPt
	m.mu.RUnlock()

	dllOK := fileExists(filepath.Join(m.exeDir, "WinDivert.dll"))
	sysOK := fileExists(filepath.Join(m.exeDir, "WinDivert64.sys"))

	return Status{
		Version:          AppVersion,
		PID:              os.Getpid(),
		IsAdmin:          proc.IsAdmin(),
		EngineRunning:    running,
		EngineError:      lastErr,
		StartedAt:        startedAt,
		ConfigPath:       m.cfgPath,
		LogPath:          m.logPath,
		WinDivertReady:   dllOK && sysOK,
		ActiveRedirectPt: activePort,
		Summary:          m.store.Summary(),
	}
}

// EmergencyCleanup stops the engine and removes any lingering WinDivert driver service.
func (m *Manager) EmergencyCleanup() string {
	m.StopEngine()
	var out string
	for _, args := range [][]string{{"stop", "WinDivert"}, {"delete", "WinDivert"}} {
		cmd := exec.Command("sc.exe", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		b, _ := cmd.CombinedOutput()
		if len(b) > 0 {
			out += string(b) + "\n"
		}
	}
	log.Printf("[WARN]  Emergency WinDivert cleanup executed")
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
