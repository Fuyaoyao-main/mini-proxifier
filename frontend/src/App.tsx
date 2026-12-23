import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  GitBranch,
  Play,
  Server,
  Settings,
  ShieldAlert,
  Square,
  Terminal,
} from 'lucide-react';
import type {
  AppConfig,
  AppStatus,
  ConnRecord,
  LogEntry,
  StreamFrame,
} from './types';
import { api, ConfigConflictError, formatRate } from './api';
import { ConnectionsView } from './components/ConnectionsView';
import { RulesView } from './components/RulesView';
import { ProxiesView } from './components/ProxiesView';
import { LogsView } from './components/LogsView';
import { SettingsView } from './components/SettingsView';

type NavTab = 'connections' | 'rules' | 'proxies' | 'logs' | 'settings';

const emptyStatus: AppStatus = {
  version: '0.6.1',
  pid: 0,
  is_admin: false,
  engine_running: false,
  config_path: '',
  log_path: '',
  windivert_ready: false,
  sys_proxy_enabled: false,
  sys_proxy_guard_active: false,
  sys_proxy_suppressed: 0,
  summary: {
    active_conns: 0,
    total_proxied: 0,
    total_direct: 0,
    total_blocked: 0,
    total_errors: 0,
    total_tx_bytes: 0,
    total_rx_bytes: 0,
    current_tx_bps: 0,
    current_rx_bps: 0,
    history: [],
  },
};

export const App: React.FC = () => {
  const [tab, setTab] = useState<NavTab>('connections');
  const [status, setStatus] = useState<AppStatus>(emptyStatus);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [connections, setConnections] = useState<ConnRecord[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [engineBusy, setEngineBusy] = useState(false);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [quickRuleProc, setQuickRuleProc] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; error?: boolean } | null>(null);
  const configVersionRef = useRef<number>(0);

  const showToast = useCallback((msg: string, error = false) => {
    setToast({ msg, error });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(t);
  }, [toast]);

  // Step 1: Establish native authenticated session before loading API resources or SSE stream.
  useEffect(() => {
    let cancelled = false;
    api
      .ensureAuth()
      .then(async () => {
        if (cancelled) return;
        setAuthReady(true);
        setAuthError(null);
        const [cfgRes, st] = await Promise.all([api.getConfig(), api.getStatus()]);
        if (cancelled) return;
        configVersionRef.current = cfgRes.version || st.saved_config_version || st.config_version || 1;
        setConfig(cfgRes.config);
        setStatus(st);
      })
      .catch((e) => {
        if (cancelled) return;
        const msg = e instanceof Error ? e.message : String(e);
        setAuthError(msg);
        showToast(`初始化会话失败：${msg}`, true);
      });
    return () => {
      cancelled = true;
    };
  }, [showToast]);

  // Step 2: Real-time SSE stream subscription (runs only after HttpOnly session cookie is established).
  useEffect(() => {
    if (!authReady) return;
    const es = new EventSource('/api/stream');
    es.onmessage = (ev) => {
      try {
        const frame = JSON.parse(ev.data) as StreamFrame;
        setStatus(frame.status);
        setConnections(frame.connections || []);
        const ver = frame.status?.saved_config_version || frame.status?.config_version || 0;
        if (ver > 0 && ver !== configVersionRef.current) {
          configVersionRef.current = ver;
          api
            .getConfig()
            .then((res) => {
              configVersionRef.current = res.version || ver;
              setConfig(res.config);
            })
            .catch(() => {});
        }
        if (frame.logs && frame.logs.length > 0) {
          setLogs((prev) => {
            const seen = new Set(prev.map((x) => x.id));
            const merged = [...prev];
            for (const item of frame.logs) {
              if (!seen.has(item.id)) merged.push(item);
            }
            return merged.length > 500 ? merged.slice(merged.length - 500) : merged;
          });
        }
      } catch {
        // Ignore malformed SSE chunk
      }
    };
    return () => es.close();
  }, [authReady]);

  const handleToggleEngine = async () => {
    const wasRunning = status.engine_running;
    setEngineBusy(true);
    try {
      const next = wasRunning ? await api.stopEngine() : await api.startEngine();
      setStatus(next);
      if (wasRunning) {
        if (next.engine_running) {
          showToast('停止接管未完全完成，请重试或使用「立即清理驱动」', true);
        } else if (next.sys_proxy_conflict) {
          showToast(`接管已停止，但系统代理恢复存在冲突：${next.sys_proxy_conflict}`, true);
        } else if (next.sys_proxy_error) {
          showToast(`接管已停止，但系统代理恢复失败：${next.sys_proxy_error}`, true);
        } else {
          showToast('透明代理接管已停止（WinDivert 句柄已释放）');
        }
      } else {
        if (!next.engine_running) {
          showToast(next.engine_error || '启动未生效，请查看日志', true);
        } else if (next.ipv6_warning) {
          showToast(`接管已启动（仅 IPv4 模式）：${next.ipv6_warning}`, true);
        } else if (next.sys_proxy_error) {
          showToast(`接管已启动，但系统代理守卫失败：${next.sys_proxy_error}`, true);
        } else {
          showToast('透明代理接管已启动并确认就绪');
        }
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    } finally {
      setEngineBusy(false);
    }
  };

  const handleRelaunchAdmin = async () => {
    try {
      await api.relaunchAdmin();
      showToast('已发起管理员提权重启，等待新实例确认加载配置后自动切换...');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleSaveConfig = async (nextCfg: AppConfig, msg: string) => {
    try {
      const res = await api.saveConfig(nextCfg, configVersionRef.current || undefined);
      configVersionRef.current = res.version;
      setConfig(res.config);
      showToast(msg);
    } catch (err) {
      if (err instanceof ConfigConflictError) {
        configVersionRef.current = err.currentVersion;
        if (err.currentConfig) {
          setConfig(err.currentConfig);
        }
        showToast(`${err.message}（界面已同步为最新配置）`, true);
      } else {
        showToast(err instanceof Error ? err.message : String(err), true);
      }
      throw err;
    }
  };

  const handleClearClosed = async () => {
    try {
      await api.clearClosedConnections();
      showToast('已清理历史连接记录');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleClearLogs = async () => {
    try {
      await api.clearLogs();
      setLogs([]);
      showToast('实时日志面板已清空（仅清理内存显示，磁盘日志未删除）');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleClearDiskLogs = async () => {
    try {
      const res = await api.clearDiskLogs();
      if (res.status) setStatus(res.status);
      showToast('磁盘日志文件及轮换备份已删除');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleQuickRule = (procName: string) => {
    setQuickRuleProc(procName);
    setTab('rules');
  };

  const proxyCount = config ? Object.keys(config.proxies || {}).length : 0;
  const ruleCount = config ? (config.rules || []).length : 0;

  return (
    <div className="app-shell">
      <aside className="rail">
        <div className="brand">
          <svg className="brand-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
            <rect x="1" y="1" width="30" height="30" rx="7" fill="url(#mpGrad)" />
            <path d="M7.5 12H22.5M18 8L23 12L18 16" stroke="#FFFFFF" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
            <path d="M24.5 20.5H9.5M14 16.5L9 20.5L14 24.5" stroke="#DBEAFE" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
            <defs>
              <linearGradient id="mpGrad" x1="1" y1="1" x2="31" y2="31" gradientUnits="userSpaceOnUse">
                <stop stopColor="#1D5EFF" />
                <stop offset="1" stopColor="#1142CE" />
              </linearGradient>
            </defs>
          </svg>
          <div>
            <div className="brand-name">Mini-Proxifier</div>
            <div className="brand-ver mono">v{status.version} · WinDivert</div>
          </div>
        </div>

        <div className="engine-panel">
          <div className="engine-status-row">
            <div className="engine-state">
              <span
                className={`status-dot ${
                  status.engine_running
                    ? 'running'
                    : status.engine_error || !status.is_admin
                    ? 'warning'
                    : ''
                }`}
              />
              <span>
                {status.engine_running
                  ? '接管运行中'
                  : status.engine_error
                  ? '引擎异常停止'
                  : '引擎已停止'}
              </span>
            </div>
            {status.engine_running && status.active_redirect_port && (
              <span className="engine-port mono">:{status.active_redirect_port}</span>
            )}
          </div>

          {status.is_admin ? (
            <button
              type="button"
              className={`btn btn-block ${status.engine_running ? 'btn-danger' : 'btn-primary'}`}
              disabled={engineBusy || !authReady}
              onClick={handleToggleEngine}
            >
              {status.engine_running ? <Square size={14} /> : <Play size={14} />}
              {engineBusy
                ? '切换中...'
                : status.engine_running
                ? '停止接管'
                : '启动接管'}
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary btn-block"
              disabled={!authReady}
              onClick={handleRelaunchAdmin}
            >
              <ShieldAlert size={14} />
              提权启动接管
            </button>
          )}
        </div>

        <nav className="nav-list" aria-label="主导航">
          <button
            type="button"
            className={`nav-item ${tab === 'connections' ? 'active' : ''}`}
            onClick={() => setTab('connections')}
          >
            <Activity size={16} />
            <span>实时连接</span>
            <span className="nav-count">{status.summary.active_conns}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === 'rules' ? 'active' : ''}`}
            onClick={() => setTab('rules')}
          >
            <GitBranch size={16} />
            <span>分流规则</span>
            <span className="nav-count">{ruleCount}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === 'proxies' ? 'active' : ''}`}
            onClick={() => setTab('proxies')}
          >
            <Server size={16} />
            <span>代理服务器</span>
            <span className="nav-count">{proxyCount}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === 'logs' ? 'active' : ''}`}
            onClick={() => setTab('logs')}
          >
            <Terminal size={16} />
            <span>实时日志</span>
            <span className="nav-count">{logs.length}</span>
          </button>

          <button
            type="button"
            className={`nav-item ${tab === 'settings' ? 'active' : ''}`}
            onClick={() => setTab('settings')}
          >
            <Settings size={16} />
            <span>系统设置</span>
          </button>
        </nav>

        <div className="rail-footer">
          <div className="rail-speed mono">
            <span className="speed-up">↑ {formatRate(status.summary.current_tx_bps)}</span>
            <span className="speed-down">↓ {formatRate(status.summary.current_rx_bps)}</span>
          </div>
          <div className="rail-hint">
            {status.sys_proxy_guard_active
              ? '手动代理开关守卫中'
              : status.sys_proxy_enabled
              ? 'Windows 手动代理开启中'
              : config?.close_to_tray === false
              ? '关闭窗口将直接退出'
              : '关闭窗口自动隐藏至托盘'}
          </div>
        </div>
      </aside>

      <main className="main-area">
        {authError && (
          <div className="admin-banner">
            <div className="admin-banner-text">
              <ShieldAlert size={16} />
              <span>鉴权未就绪：{authError}</span>
            </div>
          </div>
        )}

        {!status.is_admin && authReady && (
          <div className="admin-banner">
            <div className="admin-banner-text">
              <ShieldAlert size={16} />
              <span>
                当前为标准用户权限（可编辑规则与测速代理，但无法加载 WinDivert 驱动开启拦截）。
              </span>
            </div>
            <button type="button" className="btn btn-sm btn-primary" onClick={handleRelaunchAdmin}>
              以管理员身份重启
            </button>
          </div>
        )}

        {status.engine_error && !status.engine_running && (
          <div className="admin-banner">
            <div className="admin-banner-text">
              <ShieldAlert size={16} />
              <span>引擎最近异常停止：{status.engine_error}</span>
            </div>
          </div>
        )}

        {(status.sys_proxy_error || status.sys_proxy_conflict || status.ipv6_warning) && (
          <div className="admin-banner">
            <div className="admin-banner-text">
              <ShieldAlert size={16} />
              <span>
                {[status.ipv6_warning, status.sys_proxy_conflict, status.sys_proxy_error]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
            </div>
          </div>
        )}

        {tab === 'connections' && (
          <ConnectionsView
            summary={status.summary}
            connections={connections}
            engineRunning={status.engine_running}
            isAdmin={status.is_admin}
            onClearClosed={handleClearClosed}
            onQuickRuleForProcess={handleQuickRule}
          />
        )}

        {tab === 'rules' && config && (
          <RulesView
            config={config}
            initialNewRuleProc={quickRuleProc}
            onClearInitialProc={() => setQuickRuleProc(null)}
            onSaveConfig={handleSaveConfig}
            onError={(m) => showToast(m, true)}
          />
        )}

        {tab === 'proxies' && config && (
          <ProxiesView
            config={config}
            onSaveConfig={handleSaveConfig}
            onError={(m) => showToast(m, true)}
          />
        )}

        {tab === 'logs' && (
          <LogsView
            logs={logs}
            diskLogSizeBytes={status.disk_log_size_bytes || 0}
            onClearLogs={handleClearLogs}
            onClearDiskLogs={handleClearDiskLogs}
            onToast={(m) => showToast(m)}
          />
        )}

        {tab === 'settings' && config && (
          <SettingsView
            config={config}
            status={status}
            onSaveConfig={handleSaveConfig}
            onClearDiskLogs={handleClearDiskLogs}
            onStatusUpdate={setStatus}
            onToast={(m) => showToast(m)}
            onError={(m) => showToast(m, true)}
          />
        )}
      </main>

      {toast && (
        <div className={`toast ${toast.error ? 'error' : ''}`} role="status">
          {toast.msg}
        </div>
      )}
    </div>
  );
};
