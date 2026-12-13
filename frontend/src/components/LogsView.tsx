import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Copy, Search, Trash2 } from 'lucide-react';
import type { LogEntry } from '../types';
import { formatBytes } from '../api';

interface Props {
  logs: LogEntry[];
  diskLogSizeBytes: number;
  onClearLogs: () => void;
  onClearDiskLogs: () => void;
  onToast: (msg: string) => void;
}

export const LogsView: React.FC<Props> = ({
  logs,
  diskLogSizeBytes,
  onClearLogs,
  onClearDiskLogs,
  onToast,
}) => {
  const [levelFilter, setLevelFilter] = useState<string>('ALL');
  const [query, setQuery] = useState('');
  const [autoScroll, setAutoScroll] = useState(true);
  const bottomRef = useRef<HTMLDivElement>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((l) => {
      if (levelFilter !== 'ALL' && l.level !== levelFilter) return false;
      if (!q) return true;
      return l.message.toLowerCase().includes(q) || l.level.toLowerCase().includes(q);
    });
  }, [logs, levelFilter, query]);

  useEffect(() => {
    if (autoScroll && bottomRef.current) {
      bottomRef.current.scrollIntoView({ behavior: 'auto' });
    }
  }, [filtered.length, autoScroll]);

  const copyAll = async () => {
    const text = filtered.map((l) => `${l.time} [${l.level}] ${l.message}`).join('\n');
    try {
      await navigator.clipboard.writeText(text);
      onToast(`已复制 ${filtered.length} 条日志`);
    } catch {
      onToast('复制失败，请手动选中复制');
    }
  };

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">实时日志（内存环缓冲 · 默认不写盘访问目标）</h1>
        <div className="header-controls">
          <div className="search-wrap">
            <Search size={14} />
            <input
              className="input"
              placeholder="搜索日志内容..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="segmented">
            {['ALL', 'PROXY', 'ERROR', 'WARN', 'BLOCK', 'DIRECT'].map((lvl) => (
              <button
                key={lvl}
                type="button"
                className={levelFilter === lvl ? 'active' : ''}
                onClick={() => setLevelFilter(lvl)}
              >
                {lvl === 'ALL' ? '全部' : lvl}
              </button>
            ))}
          </div>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 'var(--text-compact)', color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
            />
            自动滚动
          </label>
          <button type="button" className="btn" onClick={copyAll}>
            <Copy size={14} />
            复制
          </button>
          <button type="button" className="btn" onClick={onClearLogs} title="仅清空当前界面的内存日志显示">
            <Trash2 size={14} />
            清空面板
          </button>
          <button
            type="button"
            className="btn"
            onClick={onClearDiskLogs}
            title="删除磁盘上的持久化日志文件与轮换备份"
          >
            <Trash2 size={14} />
            删除磁盘日志 ({formatBytes(diskLogSizeBytes)})
          </button>
        </div>
      </div>

      <div className="log-terminal">
        {filtered.length === 0 ? (
          <div style={{ color: '#64748b', padding: 12 }}>暂无匹配的日志记录。</div>
        ) : (
          filtered.map((l) => (
            <div key={l.id} className="log-line">
              <span className="log-time">{l.time}</span>
              <span className={`log-lvl-${l.level}`}>[{l.level}]</span>
              <span>{l.message}</span>
            </div>
          ))
        )}
        <div ref={bottomRef} />
      </div>
    </div>
  );
};
