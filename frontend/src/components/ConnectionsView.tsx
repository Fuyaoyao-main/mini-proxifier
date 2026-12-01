import React, { useMemo, useState } from 'react';
import { Search, Trash2, X, PlusCircle } from 'lucide-react';
import type { ActionType, ConnRecord, TelemetrySummary } from '../types';
import { formatBytes, formatDuration } from '../api';
import { TrafficSparkline } from './TrafficSparkline';

interface Props {
  summary: TelemetrySummary;
  connections: ConnRecord[];
  engineRunning: boolean;
  isAdmin: boolean;
  onClearClosed: () => void;
  onQuickRuleForProcess: (procName: string) => void;
}

export const ConnectionsView: React.FC<Props> = ({
  summary,
  connections,
  engineRunning,
  isAdmin,
  onClearClosed,
  onQuickRuleForProcess,
}) => {
  const [query, setQuery] = useState('');
  const [actionFilter, setActionFilter] = useState<'all' | ActionType>('all');
  const [selectedId, setSelectedId] = useState<number | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return connections.filter((c) => {
      if (actionFilter !== 'all' && c.action !== actionFilter) return false;
      if (!q) return true;
      return (
        c.proc_name.toLowerCase().includes(q) ||
        c.target_host.toLowerCase().includes(q) ||
        c.target_ip.toLowerCase().includes(q) ||
        c.rule_name.toLowerCase().includes(q) ||
        (c.proxy_key || '').toLowerCase().includes(q) ||
        String(c.target_port).includes(q)
      );
    });
  }, [connections, query, actionFilter]);

  const selected = useMemo(
    () => connections.find((c) => c.id === selectedId) || null,
    [connections, selectedId]
  );

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">实时连接</h1>
        <div className="header-controls">
          <div className="search-wrap">
            <Search size={14} />
            <input
              className="input"
              placeholder="筛选进程、域名、IP 或规则..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="segmented" role="tablist" aria-label="动作筛选">
            {([
              ['all', '全部'],
              ['proxy', '代理'],
              ['direct', '直连'],
              ['block', '阻断'],
            ] as const).map(([val, label]) => (
              <button
                key={val}
                type="button"
                className={actionFilter === val ? 'active' : ''}
                onClick={() => setActionFilter(val)}
              >
                {label}
              </button>
            ))}
          </div>
          <button
            type="button"
            className="btn"
            onClick={onClearClosed}
            title="清理已关闭的历史连接记录"
          >
            <Trash2 size={14} />
            清理已关闭
          </button>
        </div>
      </div>

      <div className="telemetry-strip">
        <TrafficSparkline
          history={summary.history}
          txBps={summary.current_tx_bps}
          rxBps={summary.current_rx_bps}
        />
        <div className="telemetry-cell">
          <div className="telemetry-label">活跃代理连接</div>
          <div className="telemetry-value">{summary.active_conns}</div>
          <div className="telemetry-sub tabular">错误 {summary.total_errors}</div>
        </div>
        <div className="telemetry-cell">
          <div className="telemetry-label">累计代理</div>
          <div className="telemetry-value">{summary.total_proxied}</div>
          <div className="telemetry-sub tabular">阻断 {summary.total_blocked}</div>
        </div>
        <div className="telemetry-cell">
          <div className="telemetry-label">累计直连</div>
          <div className="telemetry-value">{summary.total_direct}</div>
          <div className="telemetry-sub">旁路直通</div>
        </div>
        <div className="telemetry-cell">
          <div className="telemetry-label">累计流量</div>
          <div className="telemetry-value mono" style={{ fontSize: '0.9rem' }}>
            ↓ {formatBytes(summary.total_rx_bytes)}
          </div>
          <div className="telemetry-sub mono">↑ {formatBytes(summary.total_tx_bytes)}</div>
        </div>
      </div>

      <div className="table-scroll">
        {filtered.length === 0 ? (
          <div className="empty-state">
            <strong>{engineRunning ? '正在监听出站 TCP 连接' : '拦截引擎尚未启动'}</strong>
            <span>
              {engineRunning
                ? '命中规则的进程发起联网请求后，将在这里实时显示域名、通道与流量。'
                : isAdmin
                ? '在左侧点击「启动接管」即可开始进程级透明代理。'
                : '在左侧点击「提权启动接管」授予管理员权限后即可开始进程级透明代理。'}
            </span>
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '18%' }}>进程 / PID</th>
                <th style={{ width: '31%' }}>目标地址</th>
                <th style={{ width: '13%' }}>规则</th>
                <th style={{ width: '14%' }}>动作 / 通道</th>
                <th style={{ width: '11%' }}>上传 / 下载</th>
                <th style={{ width: '6%' }}>时长</th>
                <th style={{ width: '7%' }}>状态</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((c) => (
                <tr
                  key={c.id}
                  className={selectedId === c.id ? 'selected' : ''}
                  onClick={() => setSelectedId(selectedId === c.id ? null : c.id)}
                  style={{ cursor: 'pointer' }}
                >
                  <td title={c.proc_path || c.proc_name}>
                    <strong>{c.proc_name || 'Unknown'}</strong>{' '}
                    <span className="mono" style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>
                      #{c.pid}
                    </span>
                  </td>
                  <td className="mono" title={`${c.target_host}:${c.target_port} (${c.target_ip})`}>
                    {c.target_host}:{c.target_port}
                    {c.protocol && c.protocol !== 'IP' && (
                      <span className="tag tag-proto">{c.protocol}</span>
                    )}
                  </td>
                  <td title={c.rule_name}>{c.rule_name}</td>
                  <td>
                    {c.action === 'proxy' && (
                      <span className="tag tag-proxy" title={c.proxy_addr}>
                        代理 · {c.proxy_key}
                      </span>
                    )}
                    {c.action === 'direct' && <span className="tag tag-direct">直连</span>}
                    {c.action === 'block' && <span className="tag tag-block">阻断</span>}
                  </td>
                  <td className="mono" style={{ fontSize: '0.76rem' }}>
                    {c.action === 'proxy'
                      ? `${formatBytes(c.bytes_sent)} / ${formatBytes(c.bytes_recv)}`
                      : '-'}
                  </td>
                  <td className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                    {c.action === 'proxy' ? formatDuration(c.duration_ms) : '-'}
                  </td>
                  <td>
                    {c.status === 'active' && <span className="tag tag-proxy">活跃</span>}
                    {c.status === 'closed' && <span className="tag tag-direct">结束</span>}
                    {c.status === 'blocked' && <span className="tag tag-block">已拦</span>}
                    {c.status === 'error' && (
                      <span className="tag tag-error" title={c.error}>
                        异常
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="inspector">
          <div className="inspector-top">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <strong>{selected.proc_name}</strong>
              <span className="mono" style={{ color: 'var(--text-muted)' }}>
                PID {selected.pid}
              </span>
              {selected.error && <span className="tag tag-error">{selected.error}</span>}
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              {selected.proc_name && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onQuickRuleForProcess(selected.proc_name)}
                >
                  <PlusCircle size={13} />
                  为此进程新建规则
                </button>
              )}
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setSelectedId(null)}
                aria-label="关闭详情"
              >
                <X size={15} />
              </button>
            </div>
          </div>
          <div className="inspector-grid">
            <div className="inspector-field">
              <div className="inspector-k">完整路径</div>
              <div className="inspector-v mono" title={selected.proc_path || '-'}>
                {selected.proc_path || '-'}
              </div>
            </div>
            <div className="inspector-field">
              <div className="inspector-k">嗅探域名 / 原始 IP</div>
              <div className="inspector-v mono">
                {selected.target_host}:{selected.target_port} ({selected.target_ip})
              </div>
            </div>
            <div className="inspector-field">
              <div className="inspector-k">上游通道</div>
              <div className="inspector-v mono">
                {selected.proxy_key ? `${selected.proxy_key} (${selected.proxy_addr})` : selected.action}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
