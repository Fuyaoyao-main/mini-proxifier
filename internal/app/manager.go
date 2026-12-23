package app

import (
	"context"
	"crypto/sha256"
	"errors"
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
	"mini-proxifier/internal/version"
	"mini-proxifier/internal/windivert"
)

// AppVersion exposes the unified build-injected semantic version.
var AppVersion = version.Version

// ErrConfigVersionConflict indicates a stale client attempted to overwrite a newer saved config.
type ErrConfigVersionConflict struct {
	Expected uint64
	Current  uint64
}

func (e ErrConfigVersionConflict) Error() string {
	return fmt.Sprintf("配置版本已过期（提交版本 v%d，当前最新版本 v%d），请刷新后重试", e.Expected, e.Current)
}

// CleanupResult reports step-by-step confirmation of emergency stop and WinDivert driver cleanup.
type CleanupResult struct {
	OK               bool                   `json:"ok"`
	EngineStopped    bool                   `json:"engine_stopped"`
	EngineStopError  string                 `json:"engine_stop_error,omitempty"`
	SysProxyRestored bool                   `json:"sys_proxy_restored"`
	SysProxyConflict string                 `json:"sys_proxy_conflict,omitempty"`
	SysProxyError    string                 `json:"sys_proxy_error,omitempty"`
	Driver           windivert.UnloadResult `json:"driver"`
	Message          string                 `json:"message"`
}

type Status struct {
	Version              string            `json:"version"`
	PID                  int               `json:"pid"`
	IsAdmin              bool              `json:"is_admin"`
	EngineRunning        bool              `json:"engine_running"`
	EngineError          string            `json:"engine_error,omitempty"`
	StartedAt            int64             `json:"started_at,omitempty"`
	ConfigPath           string            `json:"config_path"`
	LogPath              string            `json:"log_path"`
	DiskLogSizeBytes     int64             `json:"disk_log_size_bytes"`
	WinDivertReady       bool              `json:"windivert_ready"`
	WinDivertError       string            `json:"windivert_error,omitempty"`
	ActiveRedirectPt     uint16            `json:"active_redirect_port,omitempty"`
	IPv6Supported        bool              `json:"ipv6_supported"`
	IPv6Warning          string            `json:"ipv6_warning,omitempty"`
	SendErrors           int64             `json:"send_errors"`
	LastSendError        string            `json:"last_send_error,omitempty"`
	UnresolvedOwnerCount int64             `json:"unresolved_owner_count"`
	SysProxyEnabled      bool              `json:"sys_proxy_enabled"`
	SysProxyServer       string            `json:"sys_proxy_server,omitempty"`
	SysProxyGuardActive  bool              `json:"sys_proxy_guard_active"`
	SysProxySuppressed   int64             `json:"sys_proxy_suppressed"`
	SysProxyError        string            `json:"sys_proxy_error,omitempty"`
	SysProxyConflict     string            `json:"sys_proxy_conflict,omitempty"`
	ConfigVersion        uint64            `json:"config_version"`
	SavedConfigVersion   uint64            `json:"saved_config_version"`
	AppliedConfigVersion uint64            `json:"applied_config_version"`
	Summary              telemetry.Summary `json:"summary"`
}

// Manager coordinates config persistence, telemetry, and Engine start/stop/hot-reload
// through a single serialized control mutex so save, start, stop, and cleanup never race.
type Manager struct {
	cfgPath string
	logPath string
	exeDir  string
	store   *telemetry.Store

	opMu sync.Mutex // serializes SaveAndApplyConfig, StartEngine, StopEngine, EmergencyCleanup

	mu               sync.RWMutex
	cfg              *config.Config
	eng              *engine.Engine
	running          bool
	lastErr          string
	lastSysProxyErr  string
	lastSysProxyConf string
	startedAt        int64
	activeRedirectPt uint16
	ipv6Supported    bool
	ipv6Warning      string
	cancel           context.CancelFunc
	doneCh           chan struct{}
	savedVersion     atomic.Uint64
	appliedVersion   atomic.Uint64
	lastDiskHash     [32]byte
	hasDiskHash      bool

	onStateChange        func()
	onConfigChange       func(*config.Config)
	clearDiskLogFn       func() error
	dropQueuedSinkLogsFn func()
	unloadDriverFn       func() (windivert.UnloadResult, error)
	isAdminFn            func() bool
	newEngineFn          func(cfg *config.Config, store *telemetry.Store, onChg func()) *engine.Engine
}

func NewManager(cfgPath, logPath string, store *telemetry.Store) (*Manager, error) {
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("resolve config path %q: %w", cfgPath, err)
	}
	absLog := logPath
	if absLog != "" {
		if p, err := filepath.Abs(absLog); err == nil {
			absLog = p
		}
	}

	unlockPath, lockErr := acquireConfigPathLock(absCfg)
	if lockErr != nil {
		return nil, fmt.Errorf("lock config %q: %w", absCfg, lockErr)
	}
	defer unlockPath()

	cfg, err := config.Load(absCfg)
	if err != nil {
		if os.IsNotExist(err) || !fileExists(absCfg) {
			cfg = config.DefaultConfig()
			if saveErr := config.Save(absCfg, cfg); saveErr != nil {
				return nil, fmt.Errorf("initialize default config at %q: %w", absCfg, saveErr)
			}
		} else {
			return nil, err
		}
	}
	diskHash, hasHash, hashErr := readFileHash(absCfg)
	if hashErr != nil {
		return nil, fmt.Errorf("hash config %q: %w", absCfg, hashErr)
	}
	exeDir := filepath.Dir(absCfg)
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	mgr := &Manager{
		cfgPath:        absCfg,
		logPath:        absLog,
		exeDir:         exeDir,
		store:          store,
		cfg:            cfg,
		lastDiskHash:   diskHash,
		hasDiskHash:    hasHash,
		unloadDriverFn: windivert.UnloadDriverDetailed,
		isAdminFn:      proc.IsAdmin,
		newEngineFn:    engine.NewWithCallbacks,
	}
	mgr.savedVersion.Store(1)
	mgr.appliedVersion.Store(0)
	return mgr, nil
}

func (m *Manager) ConfigPath() string { return m.cfgPath }
func (m *Manager) LogPath() string    { return m.logPath }

func (m *Manager) SetOnStateChange(fn func()) {
	m.mu.Lock()
	m.onStateChange = fn
	m.mu.Unlock()
}

func (m *Manager) SetOnConfigChange(fn func(*config.Config)) {
	m.mu.Lock()
	m.onConfigChange = fn
	cfg := m.cfg.Clone()
	m.mu.Unlock()
	if fn != nil && cfg != nil {
		fn(cfg)
	}
}

func (m *Manager) SetClearDiskLogFunc(fn func() error) {
	m.mu.Lock()
	m.clearDiskLogFn = fn
	m.mu.Unlock()
}

func (m *Manager) SetDropQueuedSinkLogsFunc(fn func()) {
	m.mu.Lock()
	m.dropQueuedSinkLogsFn = fn
	m.mu.Unlock()
}

func (m *Manager) ClearMemoryLogs() {
	m.mu.RLock()
	dropFn := m.dropQueuedSinkLogsFn
	m.mu.RUnlock()
	if dropFn != nil {
		dropFn()
	}
	if m.store != nil {
		m.store.ClearLogs()
	}
}

func (m *Manager) ClearDiskLog() error {
	m.mu.RLock()
	fn := m.clearDiskLogFn
	m.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	if m.logPath == "" {
		return nil
	}
	if err := os.Truncate(m.logPath, 0); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(m.logPath + ".1")
	return nil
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

// Config returns a deep copy including decrypted secrets for internal Go callers.
func (m *Manager) Config() *config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.Clone()
}

// RedactedConfig returns a deep copy safe for HTTP API responses (passwords stripped, password_set populated).
func (m *Manager) RedactedConfig() *config.Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.RedactedForAPI()
}

func (m *Manager) SavedConfigVersion() uint64 {
	return m.savedVersion.Load()
}

func (m *Manager) AppliedConfigVersion() uint64 {
	return m.appliedVersion.Load()
}

// ResolveProxyForTest fills in the server-side decrypted password when testing a saved proxy
// whose secret was redacted in the UI.
func (m *Manager) ResolveProxyForTest(proxyKey string, incoming config.ProxyConfig) config.ProxyConfig {
	out := incoming
	if out.Password == "" && out.PasswordAction != config.PasswordActionClear && proxyKey != "" {
		m.mu.RLock()
		if prev, ok := m.cfg.Proxies[proxyKey]; ok {
			out.Password = prev.Password
		}
		m.mu.RUnlock()
	}
	out.PasswordSet = false
	out.PasswordAction = ""
	out.PasswordSourceKey = ""
	return out
}

func (m *Manager) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// SaveAndApplyConfig validates, merges preserved proxy secrets, checks optimistic version lock,
// atomically persists to disk, and applies to a running engine under a single serialized lock.
func (m *Manager) SaveAndApplyConfig(expectedVersion uint64, incoming *config.Config) (*config.Config, uint64, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	curVer := m.savedVersion.Load()
	if expectedVersion != 0 && expectedVersion != curVer {
		return nil, curVer, ErrConfigVersionConflict{Expected: expectedVersion, Current: curVer}
	}

	unlockPath, lockErr := acquireConfigPathLock(m.cfgPath)
	if lockErr != nil {
		return nil, curVer, fmt.Errorf("lock config %q: %w", m.cfgPath, lockErr)
	}
	defer unlockPath()

	diskHash, diskExists, hashErr := readFileHash(m.cfgPath)
	if hashErr != nil {
		return nil, curVer, fmt.Errorf("read config %q before save: %w", m.cfgPath, hashErr)
	}
	m.mu.RLock()
	lastHash := m.lastDiskHash
	hasLastHash := m.hasDiskHash
	existing := m.cfg.Clone()
	m.mu.RUnlock()

	if hasLastHash && diskExists && diskHash != lastHash {
		nextVer := m.savedVersion.Add(1)
		if latest, loadErr := config.Load(m.cfgPath); loadErr == nil {
			m.mu.Lock()
			m.cfg = latest
			m.lastDiskHash = diskHash
			m.hasDiskHash = true
			cfgCb := m.onConfigChange
			m.mu.Unlock()
			if cfgCb != nil {
				cfgCb(latest.Clone())
			}
			m.notifyChange()
		} else {
			return nil, nextVer, fmt.Errorf("配置文件已被外部修改且无法解析: %w", loadErr)
		}
		return nil, nextVer, ErrConfigVersionConflict{Expected: expectedVersion, Current: nextVer}
	}

	merged := incoming.Clone()
	if merged == nil {
		return nil, curVer, fmt.Errorf("config payload cannot be empty")
	}
	merged.MergeProxySecrets(existing)

	if err := config.Save(m.cfgPath, merged); err != nil {
		return nil, curVer, err
	}
	loaded, err := config.Load(m.cfgPath)
	if err != nil {
		return nil, curVer, err
	}
	newHash, hasNewHash, hashErr := readFileHash(m.cfgPath)
	if hashErr != nil {
		return nil, curVer, fmt.Errorf("hash saved config %q: %w", m.cfgPath, hashErr)
	}

	nextVer := m.savedVersion.Add(1)

	m.mu.Lock()
	m.cfg = loaded
	m.lastDiskHash = newHash
	m.hasDiskHash = hasNewHash
	eng := m.eng
	running := m.running
	cfgCb := m.onConfigChange
	m.mu.Unlock()

	if cfgCb != nil {
		cfgCb(loaded.Clone())
	}

	if running && eng != nil {
		spErr := eng.ReloadConfig(loaded)
		spStop := eng.LastSysProxyStopResult()
		m.appliedVersion.Store(nextVer)
		m.mu.Lock()
		if spErr != nil {
			m.lastSysProxyErr = spErr.Error()
		} else {
			m.lastSysProxyErr = ""
		}
		if !loaded.DisableSystemProxy {
			m.lastSysProxyConf = spStop.ConflictDetail
		} else {
			m.lastSysProxyConf = ""
		}
		m.mu.Unlock()
	} else {
		log.Printf("[INFO]  Configuration saved to %s (v%d)", m.cfgPath, nextVer)
	}
	m.notifyChange()
	return loaded.RedactedForAPI(), nextVer, nil
}

// StartEngine starts interception and waits until packet loops report ready (or fail) before marking running=true.
func (m *Manager) StartEngine() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	if !m.isAdminFn() {
		return fmt.Errorf("需要管理员权限才能加载 WinDivert 驱动，请点击右上角「以管理员身份重启」")
	}

	m.mu.RLock()
	alreadyRunning := m.running
	cfg := m.cfg.Clone()
	savedVer := m.savedVersion.Load()
	m.mu.RUnlock()
	if alreadyRunning {
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	eng := m.newEngineFn(cfg, m.store, m.notifyChange)
	doneCh := make(chan struct{})
	readyCh := make(chan engine.ReadyInfo, 1)
	errCh := make(chan error, 1)

	eng.SetOnReady(func(info engine.ReadyInfo) {
		select {
		case readyCh <- info:
		default:
		}
	})

	go func() {
		err := eng.Run(ctx)
		spStop := eng.LastSysProxyStopResult()
		m.mu.Lock()
		if m.eng == eng {
			m.running = false
			m.eng = nil
			m.cancel = nil
			m.activeRedirectPt = 0
		}
		if err != nil {
			m.lastErr = err.Error()
			log.Printf("[ERROR] Engine stopped with error: %v", err)
		}
		if spStop.Error != "" {
			m.lastSysProxyErr = spStop.Error
		}
		if spStop.ConflictDetail != "" {
			m.lastSysProxyConf = spStop.ConflictDetail
		}
		close(doneCh)
		m.mu.Unlock()
		errCh <- err
		m.notifyChange()
	}()

	select {
	case err := <-errCh:
		cancel()
		if err == nil {
			err = fmt.Errorf("拦截引擎在就绪前意外退出")
		}
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		m.notifyChange()
		return err

	case info := <-readyCh:
		m.mu.Lock()
		select {
		case <-doneCh:
			lastErr := m.lastErr
			m.mu.Unlock()
			cancel()
			if lastErr == "" {
				lastErr = "拦截引擎在就绪提交前意外退出"
			}
			m.notifyChange()
			return errors.New(lastErr)
		default:
		}
		m.eng = eng
		m.cancel = cancel
		m.doneCh = doneCh
		m.running = true
		m.lastErr = ""
		m.lastSysProxyErr = info.SysProxyError
		m.lastSysProxyConf = ""
		m.startedAt = time.Now().UnixMilli()
		m.activeRedirectPt = info.RedirectPort
		m.ipv6Supported = info.IPv6Supported
		m.ipv6Warning = info.IPv6Warning
		m.mu.Unlock()
		m.appliedVersion.Store(savedVer)
		m.notifyChange()
		return nil

	case <-time.After(10 * time.Second):
		cancel()
		<-doneCh
		err := fmt.Errorf("启动拦截引擎超时，未收到收包循环就绪确认")
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		m.notifyChange()
		return err
	}
}

func (m *Manager) StopEngine() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.stopEngineLocked()
}

func (m *Manager) stopEngineLocked() error {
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
			return fmt.Errorf("停止拦截引擎超时，部分连接或句柄未能及时释放，请检查系统状态或尝试「立即清理驱动」")
		}
	}
	m.notifyChange()
	return nil
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	running := m.running
	lastErr := m.lastErr
	lastSPErr := m.lastSysProxyErr
	lastSPConf := m.lastSysProxyConf
	startedAt := m.startedAt
	activePort := m.activeRedirectPt
	ipv6OK := m.ipv6Supported
	ipv6Warn := m.ipv6Warning
	eng := m.eng
	m.mu.RUnlock()

	_, _, wdErr := windivert.CheckDriverFiles(m.exeDir)
	wdReady := wdErr == nil
	wdErrMsg := ""
	if wdErr != nil {
		wdErrMsg = wdErr.Error()
	}

	spState, _ := sysproxy.Query()

	var (
		guardActive     bool
		suppressed      int64
		sendErrors      int64
		lastSendErr     string
		unresolvedCount int64
	)
	if eng != nil {
		h := eng.Health()
		guardActive = h.SysProxyGuardActive
		suppressed = h.SysProxySuppressed
		sendErrors = h.SendErrors
		lastSendErr = h.LastSendError
		unresolvedCount = h.UnresolvedOwnerCount
		ipv6OK = h.IPv6Supported
		ipv6Warn = h.IPv6Warning
		if h.SysProxyError != "" {
			lastSPErr = h.SysProxyError
		}
		if h.SysProxyConflict != "" {
			lastSPConf = h.SysProxyConflict
		}
	}

	var diskLogSize int64
	if m.logPath != "" {
		if fi, err := os.Stat(m.logPath); err == nil {
			diskLogSize = fi.Size()
		}
	}

	savedVer := m.savedVersion.Load()
	appliedVer := m.appliedVersion.Load()

	return Status{
		Version:              version.Version,
		PID:                  os.Getpid(),
		IsAdmin:              m.isAdminFn(),
		EngineRunning:        running,
		EngineError:          lastErr,
		StartedAt:            startedAt,
		ConfigPath:           m.cfgPath,
		LogPath:              m.logPath,
		DiskLogSizeBytes:     diskLogSize,
		WinDivertReady:       wdReady,
		WinDivertError:       wdErrMsg,
		ActiveRedirectPt:     activePort,
		IPv6Supported:        ipv6OK,
		IPv6Warning:          ipv6Warn,
		SendErrors:           sendErrors,
		LastSendError:        lastSendErr,
		UnresolvedOwnerCount: unresolvedCount,
		SysProxyEnabled:      spState.Enabled,
		SysProxyServer:       spState.Server,
		SysProxyGuardActive:  guardActive,
		SysProxySuppressed:   suppressed,
		SysProxyError:        lastSPErr,
		SysProxyConflict:     lastSPConf,
		ConfigVersion:        savedVer,
		SavedConfigVersion:   savedVer,
		AppliedConfigVersion: appliedVer,
		Summary:              m.store.Summary(),
	}
}

// EmergencyCleanup stops the engine, verifies system proxy restoration, and unloads the
// WinDivert kernel driver service — reporting each step truthfully without hiding failures.
func (m *Manager) EmergencyCleanup() CleanupResult {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	res := CleanupResult{
		EngineStopped:    true,
		SysProxyRestored: true,
	}

	if err := m.stopEngineLocked(); err != nil {
		res.EngineStopped = false
		res.EngineStopError = err.Error()
		log.Printf("[ERROR] Emergency cleanup failed to stop engine: %v", err)
	}

	m.mu.RLock()
	spErr := m.lastSysProxyErr
	spConf := m.lastSysProxyConf
	m.mu.RUnlock()
	if spErr != "" {
		res.SysProxyRestored = false
		res.SysProxyError = spErr
	}
	if spConf != "" {
		res.SysProxyRestored = false
		res.SysProxyConflict = spConf
	}

	drvRes, drvErr := m.unloadDriverFn()
	res.Driver = drvRes
	if drvErr != nil {
		log.Printf("[WARN]  Emergency WinDivert cleanup failed: %v", drvErr)
	}

	res.OK = res.EngineStopped && res.SysProxyRestored && res.SysProxyConflict == "" && drvErr == nil && drvRes.Stopped && drvRes.Deleted
	if res.OK {
		res.Message = "拦截引擎已停止，WinDivert 驱动服务已确认停止并注销。"
		log.Printf("[WARN]  Emergency WinDivert cleanup verified complete.")
	} else {
		var parts []string
		if !res.EngineStopped {
			parts = append(parts, "停止引擎失败: "+res.EngineStopError)
		}
		if !res.SysProxyRestored {
			if res.SysProxyError != "" {
				parts = append(parts, "恢复系统代理失败: "+res.SysProxyError)
			}
			if res.SysProxyConflict != "" {
				parts = append(parts, "未自动恢复系统代理（检测到外部冲突）: "+res.SysProxyConflict)
			}
			if res.SysProxyError == "" && res.SysProxyConflict == "" {
				parts = append(parts, "系统代理未确认恢复")
			}
		}
		if drvErr != nil {
			parts = append(parts, "卸载驱动失败: "+drvErr.Error())
		} else if !drvRes.Stopped || !drvRes.Deleted {
			parts = append(parts, "WinDivert 驱动服务未确认完全停止并注销")
		}
		res.Message = joinParts(parts)
	}
	m.notifyChange()
	return res
}

func joinParts(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "；"
		}
		out += p
	}
	return out
}

func IsVersionConflict(err error) (ErrConfigVersionConflict, bool) {
	var ce ErrConfigVersionConflict
	if errors.As(err, &ce) {
		return ce, true
	}
	return ErrConfigVersionConflict{}, false
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func readFileHash(p string) ([32]byte, bool, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return [32]byte{}, false, nil
		}
		return [32]byte{}, false, err
	}
	return sha256.Sum256(data), true, nil
}
