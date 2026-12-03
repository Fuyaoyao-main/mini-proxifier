import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpToLine,
  Cpu,
  GripVertical,
  Pencil,
  Plus,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import type { ActionType, AppConfig, Rule, RunningProcess } from '../types';
import { api } from '../api';

interface Props {
  config: AppConfig;
  initialNewRuleProc?: string | null;
  onClearInitialProc: () => void;
  onSaveConfig: (cfg: AppConfig, toastMsg: string) => Promise<void>;
}

export const RulesView: React.FC<Props> = ({
  config,
  initialNewRuleProc,
  onClearInitialProc,
  onSaveConfig,
}) => {
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [modalOpen, setModalOpen] = useState(false);

  // Draft form state
  const [name, setName] = useState('');
  const [processesText, setProcessesText] = useState('');
  const [portsText, setPortsText] = useState('');
  const [action, setAction] = useState<ActionType>('proxy');
  const [proxyKey, setProxyKey] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [insertPos, setInsertPos] = useState<number>(0);
  const [saving, setSaving] = useState(false);

  // Drag-and-drop state
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [dragOverIdx, setDragOverIdx] = useState<number | null>(null);

  // Process picker state
  const [pickerOpen, setPickerOpen] = useState(false);
  const [runningProcs, setRunningProcs] = useState<RunningProcess[]>([]);
  const [pickerLoading, setPickerLoading] = useState(false);
  const [pickerQuery, setPickerQuery] = useState('');
  const [pickedNames, setPickedNames] = useState<Set<string>>(new Set());

  const proxyKeys = useMemo(() => Object.keys(config.proxies || {}).sort(), [config.proxies]);

  useEffect(() => {
    if (initialNewRuleProc) {
      openCreateModal(initialNewRuleProc);
      onClearInitialProc();
    }
  }, [initialNewRuleProc]);

  const openCreateModal = (presetProc?: string) => {
    setEditingIndex(null);
    setName(presetProc ? presetProc.replace(/\.exe$/i, '') : '');
    setProcessesText(presetProc || '');
    setPortsText('');
    setAction(proxyKeys.length > 0 ? 'proxy' : 'direct');
    setProxyKey(proxyKeys[0] || '');
    setEnabled(true);
    setInsertPos(config.rules.length);
    setModalOpen(true);
  };

  const openEditModal = (idx: number) => {
    const r = config.rules[idx];
    setEditingIndex(idx);
    setName(r.name);
    setProcessesText((r.processes || []).join(', '));
    setPortsText((r.ports || []).join(', '));
    setAction(r.action);
    setProxyKey(r.proxy || proxyKeys[0] || '');
    setEnabled(r.enabled !== false);
    setInsertPos(idx);
    setModalOpen(true);
  };

  const openProcessPicker = async () => {
    const current = new Set(
      processesText
        .split(/[,;\n]/)
        .map((s) => s.trim())
        .filter(Boolean)
    );
    setPickedNames(current);
    setPickerQuery('');
    setPickerOpen(true);
    setPickerLoading(true);
    try {
      const list = await api.listProcesses();
      setRunningProcs(list);
    } catch {
      setRunningProcs([]);
    } finally {
      setPickerLoading(false);
    }
  };

  const applyPickedProcesses = () => {
    setProcessesText(Array.from(pickedNames).join(', '));
    setPickerOpen(false);
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const procs = processesText
      .split(/[,;\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const ports = portsText
      .split(/[,;\s]/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);

    const newRule: Rule = {
      name: name.trim() || (procs[0] ? procs[0].replace(/\.exe$/i, '') : 'Rule'),
      enabled,
      processes: procs,
      ...(ports.length > 0 ? { ports } : {}),
      action,
      ...(action === 'proxy' ? { proxy: proxyKey } : {}),
    };

    const nextRules = [...config.rules];
    if (editingIndex === null) {
      const pos = Math.max(0, Math.min(insertPos, nextRules.length));
      nextRules.splice(pos, 0, newRule);
    } else {
      nextRules.splice(editingIndex, 1);
      const pos = Math.max(0, Math.min(insertPos, nextRules.length));
      nextRules.splice(pos, 0, newRule);
    }

    setSaving(true);
    try {
      await onSaveConfig({ ...config, rules: nextRules }, '分流规则已保存并实时生效');
      setModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const toggleRuleEnabled = async (idx: number) => {
    const nextRules = config.rules.map((r, i) =>
      i === idx ? { ...r, enabled: r.enabled === false ? true : false } : r
    );
    await onSaveConfig({ ...config, rules: nextRules }, '规则状态已热更新');
  };

  const reorderRule = async (fromIdx: number, toIdx: number, toastMsg = '规则优先级已更新') => {
    if (
      fromIdx === toIdx ||
      fromIdx < 0 ||
      toIdx < 0 ||
      fromIdx >= config.rules.length ||
      toIdx >= config.rules.length
    ) {
      return;
    }
    const nextRules = [...config.rules];
    const [item] = nextRules.splice(fromIdx, 1);
    nextRules.splice(toIdx, 0, item);
    await onSaveConfig({ ...config, rules: nextRules }, toastMsg);
  };

  const handleDragStart = (idx: number, e: React.DragEvent<HTMLTableRowElement>) => {
    setDragIdx(idx);
    setDragOverIdx(idx);
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', String(idx));
  };

  const handleDragOver = (idx: number, e: React.DragEvent<HTMLTableRowElement>) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    if (dragOverIdx !== idx) {
      setDragOverIdx(idx);
    }
  };

  const handleDrop = async (targetIdx: number, e: React.DragEvent<HTMLTableRowElement>) => {
    e.preventDefault();
    const from = dragIdx;
    setDragIdx(null);
    setDragOverIdx(null);
    if (from !== null && from !== targetIdx) {
      await reorderRule(from, targetIdx, `已将规则移至第 #${targetIdx + 1} 位并实时生效`);
    }
  };

  const handleDragEnd = () => {
    setDragIdx(null);
    setDragOverIdx(null);
  };

  const deleteRule = async (idx: number) => {
    const nextRules = config.rules.filter((_, i) => i !== idx);
    await onSaveConfig({ ...config, rules: nextRules }, '规则已删除并生效');
  };

  const updateDefaultAction = async (nextAction: ActionType, nextProxy?: string) => {
    const chosenProxy = nextAction === 'proxy' ? nextProxy || config.default_proxy || proxyKeys[0] || '' : '';
    await onSaveConfig(
      {
        ...config,
        default_action: nextAction,
        default_proxy: chosenProxy,
      },
      '默认兜底策略已更新'
    );
  };

  const filteredProcs = useMemo(() => {
    const q = pickerQuery.trim().toLowerCase();
    if (!q) return runningProcs;
    return runningProcs.filter(
      (p) => p.name.toLowerCase().includes(q) || p.path.toLowerCase().includes(q)
    );
  }, [runningProcs, pickerQuery]);

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">分流规则（自上而下优先匹配 · 支持拖拽排序）</h1>
        <div className="header-controls">
          <button type="button" className="btn btn-primary" onClick={() => openCreateModal()}>
            <Plus size={15} />
            新增规则
          </button>
        </div>
      </div>

      <div className="table-scroll">
        {config.rules.length === 0 ? (
          <div className="empty-state">
            <strong>暂无自定义规则</strong>
            <span>点击右上角「新增规则」为指定进程配置固定代理通道或直连白名单。</span>
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 54 }}>启用</th>
                <th style={{ width: 140 }}>优先级（拖拽）</th>
                <th style={{ width: 150 }}>规则名称</th>
                <th>目标进程 / 路径匹配</th>
                <th style={{ width: 72 }}>端口</th>
                <th style={{ width: 132 }}>动作 / 代理通道</th>
                <th style={{ width: 82 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {config.rules.map((r, idx) => {
                const isOn = r.enabled !== false;
                const isDragging = dragIdx === idx;
                const isDropBefore = dragIdx !== null && dragOverIdx === idx && dragIdx > idx;
                const isDropAfter = dragIdx !== null && dragOverIdx === idx && dragIdx < idx;
                const rowClasses = [
                  isOn ? '' : 'row-disabled',
                  isDragging ? 'row-dragging' : '',
                  isDropBefore ? 'row-drop-before' : '',
                  isDropAfter ? 'row-drop-after' : '',
                ]
                  .filter(Boolean)
                  .join(' ');

                return (
                  <tr
                    key={`${r.name}-${idx}`}
                    className={rowClasses}
                    draggable
                    onDragStart={(e) => handleDragStart(idx, e)}
                    onDragOver={(e) => handleDragOver(idx, e)}
                    onDrop={(e) => handleDrop(idx, e)}
                    onDragEnd={handleDragEnd}
                  >
                    <td>
                      <label className="switch">
                        <input
                          type="checkbox"
                          checked={isOn}
                          onChange={() => toggleRuleEnabled(idx)}
                        />
                        <span className="switch-track" />
                      </label>
                    </td>
                    <td>
                      <div className="priority-cell">
                        <span className="drag-handle" title="按住上下拖拽调整匹配顺序">
                          <GripVertical size={14} />
                        </span>
                        <span className="priority-num mono">#{idx + 1}</span>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          disabled={idx === 0}
                          onClick={() => reorderRule(idx, 0, `已将「${r.name}」置顶至 #1`)}
                          title="置顶（最高优先级）"
                        >
                          <ArrowUpToLine size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          disabled={idx === 0}
                          onClick={() => reorderRule(idx, idx - 1)}
                          title="上移优先级"
                        >
                          <ArrowUp size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          disabled={idx === config.rules.length - 1}
                          onClick={() => reorderRule(idx, idx + 1)}
                          title="下移优先级"
                        >
                          <ArrowDown size={13} />
                        </button>
                      </div>
                    </td>
                    <td>
                      <strong>{r.name}</strong>
                    </td>
                    <td className="mono" title={(r.processes || []).join(', ')}>
                      {r.processes && r.processes.length > 0 ? r.processes.join(', ') : '*（任意进程）'}
                    </td>
                    <td className="mono" style={{ color: 'var(--text-secondary)' }}>
                      {r.ports && r.ports.length > 0 ? r.ports.join(', ') : '全部'}
                    </td>
                    <td>
                      {r.action === 'proxy' && (
                        <span className="tag tag-proxy">代理 · {r.proxy}</span>
                      )}
                      {r.action === 'direct' && <span className="tag tag-direct">直连</span>}
                      {r.action === 'block' && <span className="tag tag-block">阻断</span>}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 4 }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          onClick={() => openEditModal(idx)}
                          title="编辑规则"
                        >
                          <Pencil size={14} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          onClick={() => deleteRule(idx)}
                          title="删除规则"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="default-rule-bar">
        <div>
          <strong>Default（默认兜底规则）</strong>
          <span style={{ marginLeft: 10, color: 'var(--text-muted)', fontSize: 'var(--text-compact)' }}>
            所有未命中以上规则的进程将按此策略处理
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <div className="segmented">
            {([
              ['direct', '直连'],
              ['proxy', '走代理'],
              ['block', '阻断'],
            ] as const).map(([val, label]) => (
              <button
                key={val}
                type="button"
                disabled={val === 'proxy' && proxyKeys.length === 0}
                className={config.default_action === val ? 'active' : ''}
                onClick={() => updateDefaultAction(val)}
              >
                {label}
              </button>
            ))}
          </div>
          {config.default_action === 'proxy' && (
            <select
              className="input"
              value={config.default_proxy || ''}
              onChange={(e) => updateDefaultAction('proxy', e.target.value)}
            >
              {proxyKeys.map((k) => (
                <option key={k} value={k}>
                  {k} ({config.proxies[k].address})
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{editingIndex === null ? '新增分流规则' : '编辑分流规则'}</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setModalOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleSaveRule}>
              <div className="modal-body">
                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">规则名称</label>
                    <input
                      className="input"
                      required
                      placeholder="例如：Chrome 或 开发工具"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">
                      {editingIndex === null ? '插入位置（匹配优先级）' : '规则位置（匹配优先级）'}
                    </label>
                    <select
                      className="input"
                      value={insertPos}
                      onChange={(e) => setInsertPos(Number(e.target.value))}
                    >
                      {editingIndex === null ? (
                        <>
                          <option value={0}>插入到最顶部（#1 最高优先级）</option>
                          {config.rules.map((r, i) =>
                            i === 0 ? null : (
                              <option key={`${r.name}-${i}`} value={i}>
                                插入到「{r.name}」之前（#{i + 1}）
                              </option>
                            )
                          )}
                          {config.rules.length > 0 && (
                            <option value={config.rules.length}>
                              追加到末尾（#{config.rules.length + 1}）
                            </option>
                          )}
                        </>
                      ) : (
                        config.rules.map((_, i) => (
                          <option key={i} value={i}>
                            第 #{i + 1} 位{i === 0 ? '（最高优先级）' : i === config.rules.length - 1 ? '（末尾）' : ''}
                          </option>
                        ))
                      )}
                    </select>
                  </div>
                </div>

                <div className="form-field">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <label className="form-label">匹配进程名或路径通配符（逗号分隔，留空表示任意）</label>
                    <button type="button" className="btn btn-sm" onClick={openProcessPicker}>
                      <Cpu size={13} />
                      从运行中进程选择
                    </button>
                  </div>
                  <input
                    className="input mono"
                    placeholder="例如：chrome.exe, Antigravity.exe, curl.exe"
                    value={processesText}
                    onChange={(e) => setProcessesText(e.target.value)}
                  />
                </div>

                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">目标端口（可选，逗号分隔）</label>
                    <input
                      className="input mono"
                      placeholder="留空为全部端口，如 80, 443"
                      value={portsText}
                      onChange={(e) => setPortsText(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">执行动作</label>
                    <div className="segmented" style={{ width: 'fit-content' }}>
                      {([
                        ['proxy', '走代理'],
                        ['direct', '直连'],
                        ['block', '阻断'],
                      ] as const).map(([val, label]) => (
                        <button
                          key={val}
                          type="button"
                          disabled={val === 'proxy' && proxyKeys.length === 0}
                          className={action === val ? 'active' : ''}
                          onClick={() => setAction(val)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {action === 'proxy' && (
                  <div className="form-field">
                    <label className="form-label">选择代理通道</label>
                    <select
                      className="input"
                      value={proxyKey}
                      onChange={(e) => setProxyKey(e.target.value)}
                      required
                    >
                      {proxyKeys.map((k) => (
                        <option key={k} value={k}>
                          {k} ({config.proxies[k].type.toUpperCase()} {config.proxies[k].address})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>

              <div className="modal-footer">
                <button type="button" className="btn" onClick={() => setModalOpen(false)}>
                  取消
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? '保存中...' : '保存并立即生效'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {pickerOpen && (
        <div className="modal-backdrop" onClick={() => setPickerOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>选择正在运行的进程</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setPickerOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <div className="search-wrap" style={{ width: '100%' }}>
                <Search size={14} />
                <input
                  className="input"
                  style={{ width: '100%' }}
                  placeholder="搜索进程名或可执行文件路径..."
                  value={pickerQuery}
                  onChange={(e) => setPickerQuery(e.target.value)}
                  autoFocus
                />
              </div>

              <div className="proc-picker-list">
                {pickerLoading ? (
                  <div className="empty-state" style={{ padding: 24 }}>
                    正在扫描本机运行中的进程...
                  </div>
                ) : filteredProcs.length === 0 ? (
                  <div className="empty-state" style={{ padding: 24 }}>
                    未找到匹配的进程
                  </div>
                ) : (
                  filteredProcs.map((p) => {
                    const checked = pickedNames.has(p.name);
                    return (
                      <label key={p.name} className="proc-picker-item">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const next = new Set(pickedNames);
                            if (checked) next.delete(p.name);
                            else next.add(p.name);
                            setPickedNames(next);
                          }}
                        />
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <strong className="mono">{p.name}</strong>
                            {p.count > 1 && (
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                {p.count} 个实例
                              </span>
                            )}
                          </div>
                          {p.path && <div className="proc-picker-path mono">{p.path}</div>}
                        </div>
                      </label>
                    );
                  })
                )}
              </div>
            </div>
            <div className="modal-footer">
              <span style={{ marginRight: 'auto', fontSize: 'var(--text-compact)', color: 'var(--text-muted)' }}>
                已选择 {pickedNames.size} 个进程
              </span>
              <button type="button" className="btn" onClick={() => setPickerOpen(false)}>
                取消
              </button>
              <button type="button" className="btn btn-primary" onClick={applyPickedProcesses}>
                确认填入
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
