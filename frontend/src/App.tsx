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
import { api, formatRate } from './api';
import { ConnectionsView } from './components/ConnectionsView';
import { RulesView } from './components/RulesView';
import { ProxiesView } from './components/ProxiesView';
import { LogsView } from './components/LogsView';
import { SettingsView } from './components/SettingsView';

type NavTab = 'connections' | 'rules' | 'proxies' | 'logs' | 'settings';

const emptyStatus: AppStatus = {
  version: '0.4.1',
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
  const [quickRuleProc, setQuickRuleProc] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; error?: boolean } | null>(null);
  const lastConfigVersionRef = useRef<number>(0);

  const showToast = useCallback((msg: string, error = false) => {
    setToast({ msg, error });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(t);
  }, [toast]);

  // Initial load of config + status + logs
  useEffect(() => {
    api
      .getConfig()
      .then(setConfig)
      .catch((e) => showToast(`加载配置失败：${e.message}`, true));

    api
      .getStatus()
      .then((st) => {
        if (st.config_version) {
          lastConfigVersionRef.current = st.config_version;
        }
        setStatus(st);
      })
      .catch(() => {});
  }, [showToast]);

  // Real-time SSE stream subscription
  useEffect(() => {
    const es = new EventSource('/api/stream');
    es.onmessage = (ev) => {
      try {
        const frame = JSON.parse(ev.data) as StreamFrame;
        setStatus(frame.status);
        setConnections(frame.connections || []);
        const ver = frame.status?.config_version || 0;
        if (ver > 0) {
          if (lastConfigVersionRef.current === 0) {
            lastConfigVersionRef.current = ver;
          } else if (ver !== lastConfigVersionRef.current) {
            lastConfigVersionRef.current = ver;
            api
              .getConfig()
              .then(setConfig)
              .catch(() => {});
          }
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
  }, []);

  const handleToggleEngine = async () => {
    const wasRunning = status.engine_running;
    setEngineBusy(true);
    try {
      const next = wasRunning ? await api.stopEngine() : await api.startEngine();
      setStatus(next);
      if (wasRunning) {
        if (next.engine_running) {
          showToast('停止接管未完全完成，请重试或使用「立即清理驱动」', true);
        } else {
          showToast('透明代理接管已停止并卸载驱动');
        }
      } else {
        showToast(next.engine_running ? '透明代理接管已启动' : '启动未生效，请查看日志', !next.engine_running);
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
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    }
  };

  const handleSaveConfig = async (nextCfg: AppConfig, msg: string) => {
    try {
      const saved = await api.saveConfig(nextCfg);
      if (lastConfigVersionRef.current > 0) {
        lastConfigVersionRef.current += 1;
      }
      setConfig(saved);
      showToast(msg);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
      throw err;
    }
  };

  const handleClearClosed = async () => {
    await api.clearClosedConnections();
    showToast('已清理历史连接记录');
  };

  const handleClearLogs = async () => {
    await api.clearLogs();
    setLogs([]);
    showToast('日志面板已清空');
  };

  const handleQuickRule = (procName: string) => {
    setQuickRuleProc(procName);
    setTab('rules');
  };

  const proxyCount = config ? Object.keys(config.proxies || {}).length : 0;
  const ruleCount = config ? config.rules.length : 0;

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
                  status.engine_running ? 'running' : !status.is_admin ? 'warning' : ''
                }`}
              />
              <span>{status.engine_running ? '接管运行中' : '引擎已停止'}</span>
            </div>
            {status.engine_running && status.active_redirect_port && (
              <span className="engine-port mono">:{status.active_redirect_port}</span>
            )}
          </div>

          {status.is_admin ? (
            <button
              type="button"
              className={`btn btn-block ${status.engine_running ? 'btn-danger' : 'btn-primary'}`}
              disabled={engineBusy}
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
              ? '系统代理已接管压制'
              : status.sys_proxy_enabled
              ? '系统代理开启中（可于设置接管）'
              : config?.close_to_tray === false
              ? '关闭窗口将直接退出'
              : '关闭窗口自动隐藏至托盘'}
          </div>
        </div>
      </aside>

      <main className="main-area">
        {!status.is_admin && (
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
            onClearLogs={handleClearLogs}
            onToast={(m) => showToast(m)}
          />
        )}

        {tab === 'settings' && config && (
          <SettingsView
            config={config}
            status={status}
            onSaveConfig={handleSaveConfig}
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
