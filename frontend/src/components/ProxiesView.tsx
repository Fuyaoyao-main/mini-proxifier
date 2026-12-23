import React, { useMemo, useState } from 'react';
import { Activity, ArrowRightLeft, Check, Globe, Pencil, Plus, Trash2, X } from 'lucide-react';
import type { AppConfig, ProxyConfig, ProxyNodeCheckResult, ProxyTestResult } from '../types';
import { api } from '../api';
import { ProxyNodeInspector, getNodeStatusMeta } from './ProxyNodeInspector';
import { ProxySwitchModal } from './ProxySwitchModal';
import {
  DEFAULT_SWITCH_PROXY_OPTIONS,
  applySwitchProxy,
  formatSwitchProxySummary,
  getProxyUsageSummary,
  previewSwitchProxy,
  type ProxyUsageSummary,
  type SwitchProxyOptions,
} from '../utils/proxySwitch';

interface Props {
  config: AppConfig;
  onSaveConfig: (cfg: AppConfig, toastMsg: string) => Promise<void>;
  onError: (msg: string) => void;
}

function validateAddressStrict(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return '服务器地址不能为空';
  let host = '';
  let portStr = '';
  if (trimmed.startsWith('[')) {
    const endBracket = trimmed.indexOf(']:');
    if (endBracket < 0) return 'IPv6 地址格式应为 [host]:port';
    host = trimmed.slice(1, endBracket).trim();
    portStr = trimmed.slice(endBracket + 2).trim();
  } else {
    const lastColon = trimmed.lastIndexOf(':');
    if (lastColon <= 0) return '地址格式应为 Host:Port（例如 127.0.0.1:7890）';
    host = trimmed.slice(0, lastColon).trim();
    portStr = trimmed.slice(lastColon + 1).trim();
  }
  if (!host || /\s/.test(host)) {
    return '主机名不能为空或包含空格';
  }
  if (!/^\d+$/.test(portStr)) {
    return `无效端口「${portStr}」（需为 1-65535 的整数）`;
  }
  const p = Number(portStr);
  if (!Number.isInteger(p) || p < 1 || p > 65535) {
    return `端口「${portStr}」超出范围（需在 1 到 65535 之间）`;
  }
  return null;
}

export const ProxiesView: React.FC<Props> = ({ config, onSaveConfig, onError }) => {
  const [testing, setTesting] = useState<Record<string, boolean>>({});
  const [results, setResults] = useState<Record<string, ProxyTestResult>>({});
  const [nodeChecking, setNodeChecking] = useState<Record<string, boolean>>({});
  const [nodeResults, setNodeResults] = useState<Record<string, ProxyNodeCheckResult>>({});
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [origKey, setOrigKey] = useState<string | null>(null);
  const [keyName, setKeyName] = useState('');
  const [proxyType, setProxyType] = useState<'socks5' | 'http'>('socks5');
  const [address, setAddress] = useState('127.0.0.1:7890');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [hasSavedPassword, setHasSavedPassword] = useState(false);
  const [clearPassword, setClearPassword] = useState(false);
  const [modalTestRes, setModalTestRes] = useState<ProxyTestResult | null>(null);
  const [modalTesting, setModalTesting] = useState(false);
  const [modalNodeRes, setModalNodeRes] = useState<ProxyNodeCheckResult | null>(null);
  const [modalNodeChecking, setModalNodeChecking] = useState(false);
  const [saving, setSaving] = useState(false);
  const [switchTargetKey, setSwitchTargetKey] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);

  const entries = useMemo(
    () => Object.entries(config.proxies || {}).sort(([a], [b]) => a.localeCompare(b)),
    [config.proxies]
  );

  const usageByKey = useMemo(() => {
    const map: Record<string, { usage: ProxyUsageSummary; isAllPrimary: boolean; tooltip: string }> = {};
    for (const [k] of entries) {
      const usage = getProxyUsageSummary(config, k);
      const fullPreview = previewSwitchProxy(config, k, DEFAULT_SWITCH_PROXY_OPTIONS);
      const isAllPrimary =
        fullPreview.totalChanges === 0 && !fullPreview.systemDNSEffectiveChanged && usage.totalReferences > 0;
      const parts: string[] = [];
      if (usage.isDefaultProxy) parts.push('默认兜底代理');
      if (usage.isSystemDNSProxy) {
        parts.push(usage.isSystemDNSAutoEffective ? '系统 DNS 代理（自动跟随）' : '系统 DNS 代理');
      }
      if (usage.activeRuleCount > 0) parts.push(`${usage.activeRuleCount} 条当前代理规则`);
      if (usage.profileCount > 0) parts.push(`${usage.profileCount} 个配置方案`);
      map[k] = {
        usage,
        isAllPrimary,
        tooltip: parts.length > 0 ? `正在使用：${parts.join('、')}` : '当前未被规则或系统 DNS 引用',
      };
    }
    return map;
  }, [config, entries]);

  const anyNodeChecking = useMemo(
    () => Object.values(nodeChecking).some(Boolean),
    [nodeChecking]
  );

  const runProbe = async (key: string, proxy: ProxyConfig) => {
    setTesting((prev) => ({ ...prev, [key]: true }));
    try {
      const res = await api.testProxy(proxy, 'www.google.com', 443, key);
      setResults((prev) => ({ ...prev, [key]: res }));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setTesting((prev) => ({ ...prev, [key]: false }));
    }
  };

  const testAll = async () => {
    await Promise.all(entries.map(([k, p]) => runProbe(k, p)));
  };

  const runNodeCheck = async (key: string, proxy: ProxyConfig, autoSelect = false) => {
    if (autoSelect) {
      setSelectedKey(key);
    }
    setNodeChecking((prev) => ({ ...prev, [key]: true }));
    try {
      const res = await api.checkProxyNode(proxy, key);
      setNodeResults((prev) => ({ ...prev, [key]: res }));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setNodeChecking((prev) => ({ ...prev, [key]: false }));
    }
  };

  const checkAllNodes = async () => {
    await Promise.all(entries.map(([k, p]) => runNodeCheck(k, p, false)));
  };

  const openAdd = () => {
    setOrigKey(null);
    setKeyName('');
    setProxyType('socks5');
    setAddress('127.0.0.1:7890');
    setUsername('');
    setPassword('');
    setHasSavedPassword(false);
    setClearPassword(false);
    setModalTestRes(null);
    setModalNodeRes(null);
    setModalOpen(true);
  };

  const openEdit = (k: string, p: ProxyConfig) => {
    setOrigKey(k);
    setKeyName(k);
    setProxyType(p.type);
    setAddress(p.address);
    setUsername(p.username || '');
    setPassword('');
    setHasSavedPassword(Boolean(p.password_set));
    setClearPassword(false);
    setModalTestRes(null);
    setModalNodeRes(null);
    setModalOpen(true);
  };

  const buildDraftProxy = (): ProxyConfig => {
    const trimmedAddr = address.trim();
    const trimmedUser = username.trim();
    if (clearPassword) {
      return {
        type: proxyType,
        address: trimmedAddr,
        username: trimmedUser,
        password: '',
        password_action: 'clear',
      };
    }
    if (password !== '') {
      return {
        type: proxyType,
        address: trimmedAddr,
        username: trimmedUser,
        password,
        password_action: 'replace',
      };
    }
    return {
      type: proxyType,
      address: trimmedAddr,
      username: trimmedUser,
      password: '',
      password_action: 'keep',
      ...(origKey ? { password_source_key: origKey } : {}),
    };
  };

  const handleModalTest = async () => {
    const addrErr = validateAddressStrict(address);
    if (addrErr) {
      onError(addrErr);
      return;
    }
    setModalTesting(true);
    setModalTestRes(null);
    try {
      const res = await api.testProxy(buildDraftProxy(), 'www.google.com', 443, origKey || undefined);
      setModalTestRes(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalTesting(false);
    }
  };

  const handleModalNodeCheck = async () => {
    const addrErr = validateAddressStrict(address);
    if (addrErr) {
      onError(addrErr);
      return;
    }
    setModalNodeChecking(true);
    setModalNodeRes(null);
    try {
      const res = await api.checkProxyNode(buildDraftProxy(), origKey || undefined);
      setModalNodeRes(res);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalNodeChecking(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedKey = keyName.trim();
    if (!trimmedKey) {
      onError('代理名称不能为空');
      return;
    }
    const addrErr = validateAddressStrict(address);
    if (addrErr) {
      onError(addrErr);
      return;
    }

    const existingProxies = config.proxies || {};
    // Reject silent overwrite of an existing different proxy name on add or rename.
    if ((!origKey && Object.prototype.hasOwnProperty.call(existingProxies, trimmedKey)) ||
        (origKey && origKey !== trimmedKey && Object.prototype.hasOwnProperty.call(existingProxies, trimmedKey))) {
      onError(`代理名称「${trimmedKey}」已存在，请使用其他名称或直接编辑已有项`);
      return;
    }

    const nextProxies: Record<string, ProxyConfig> = { ...existingProxies };
    let nextRules = config.rules || [];
    let nextDefaultProxy = config.default_proxy;
    let nextSystemDNSProxy = config.system_dns_proxy;
    let nextProfiles = config.profiles;

    if (origKey && origKey !== trimmedKey) {
      delete nextProxies[origKey];
      nextRules = nextRules.map((r) => (r.proxy === origKey ? { ...r, proxy: trimmedKey } : r));
      if (nextDefaultProxy === origKey) {
        nextDefaultProxy = trimmedKey;
      }
      if (nextSystemDNSProxy === origKey) {
        nextSystemDNSProxy = trimmedKey;
      }
      if (nextProfiles && nextProfiles.length > 0) {
        nextProfiles = nextProfiles.map((prof) => ({
          ...prof,
          rules: (prof.rules || []).map((r) => (r.proxy === origKey ? { ...r, proxy: trimmedKey } : r)),
          default_proxy: prof.default_proxy === origKey ? trimmedKey : prof.default_proxy,
        }));
      }
    }

    nextProxies[trimmedKey] = buildDraftProxy();

    setSaving(true);
    try {
      await onSaveConfig(
        {
          ...config,
          proxies: nextProxies,
          rules: nextRules,
          default_proxy: nextDefaultProxy,
          system_dns_proxy: nextSystemDNSProxy,
          profiles: nextProfiles,
        },
        `代理服务器「${trimmedKey}」已保存并生效`
      );
      if (origKey && origKey !== trimmedKey) {
        setNodeResults((prev) => {
          if (!prev[origKey]) return prev;
          const next = { ...prev, [trimmedKey]: prev[origKey] };
          delete next[origKey];
          return next;
        });
        if (selectedKey === origKey) {
          setSelectedKey(trimmedKey);
        }
      }
      if (modalNodeRes) {
        setNodeResults((prev) => ({ ...prev, [trimmedKey]: modalNodeRes }));
      }
      setModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (key: string) => {
    const refs: string[] = [];
    if ((config.rules || []).some((r) => r.action === 'proxy' && r.proxy === key)) {
      refs.push('当前分流规则');
    }
    if (config.default_action === 'proxy' && config.default_proxy === key) {
      refs.push('默认兜底策略');
    }
    if (config.system_dns_proxy === key) {
      refs.push('系统 DNS 通道设置');
    }
    for (const prof of config.profiles || []) {
      const inProfRules = (prof.rules || []).some((r) => r.action === 'proxy' && r.proxy === key);
      const inProfDef = prof.default_action === 'proxy' && prof.default_proxy === key;
      if (inProfRules || inProfDef) {
        refs.push(`方案「${prof.name}」`);
      }
    }
    if (refs.length > 0) {
      onError(`代理「${key}」正被 ${refs.join('、')} 引用，请先修改对应引用后再删除`);
      return;
    }
    const nextProxies = { ...(config.proxies || {}) };
    delete nextProxies[key];
    await onSaveConfig({ ...config, proxies: nextProxies }, `代理服务器「${key}」已删除`);
    if (selectedKey === key) {
      setSelectedKey(null);
    }
    if (switchTargetKey === key) {
      setSwitchTargetKey(null);
    }
  };

  const handleConfirmSwitch = async (options: SwitchProxyOptions) => {
    if (!switchTargetKey) return;
    let built: ReturnType<typeof applySwitchProxy>;
    try {
      built = applySwitchProxy(config, switchTargetKey, options);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
      return;
    }
    setSwitching(true);
    try {
      await onSaveConfig(built.nextConfig, formatSwitchProxySummary(built.preview));
      setSwitchTargetKey(null);
    } finally {
      setSwitching(false);
    }
  };

  const renderProbeStage = (res: ProxyTestResult) => {
    if (res.ok) {
      return (
        <span className="tag tag-proxy mono">
          HTTP {res.status_code} · {res.total_ms}ms (TCP {res.tcp_ms}ms)
        </span>
      );
    }
    const stages = [
      res.tcp_ok ? 'TCP✓' : 'TCP✗',
      res.tunnel_ok ? '隧道✓' : '隧道✗',
      res.target.endsWith(':443') ? (res.tls_ok ? 'TLS✓' : 'TLS✗') : '',
      res.status_code ? `HTTP ${res.status_code}` : '',
    ]
      .filter(Boolean)
      .join(' ');
    return (
      <span className="tag tag-error" title={`${stages} · ${res.error || ''}`}>
        {stages ? `[${stages}] ` : ''}
        {res.error}
      </span>
    );
  };

  const renderNodeCell = (res: ProxyNodeCheckResult) => {
    const meta = getNodeStatusMeta(res.node_status);
    const ipText = res.exit_ip
      ? `${res.exit_ip}${res.country_code ? ` (${res.country_code})` : ''}`
      : res.ip_error
        ? 'IP 查询失败'
        : '';
    return (
      <div className="node-status-cell" title={res.summary}>
        <div className="node-status-row">
          <span className={meta.badgeClass}>{meta.label}</span>
          {res.google_latency_ms > 0 && (
            <span className="node-ip-meta mono">{res.google_latency_ms}ms</span>
          )}
        </div>
        {ipText && <span className="node-ip-meta mono">{ipText}</span>}
      </div>
    );
  };

  const renderModalNodePreview = (res: ProxyNodeCheckResult) => {
    const meta = getNodeStatusMeta(res.node_status);
    const loc = [res.country, res.city].filter(Boolean).join(' · ');
    return (
      <div className="node-modal-preview">
        <div className="node-modal-preview-top">
          <span className={meta.badgeClass}>{meta.label}</span>
          <span>{res.summary}</span>
        </div>
        <div className="node-modal-preview-meta">
          <span>
            出口 IP：
            <strong className="mono">
              {res.exit_ip || (res.ip_error ? '查询失败' : '—')}
            </strong>
            {res.country_code ? ` (${res.country_code})` : ''}
          </span>
          {loc && <span>地区：{loc}</span>}
          {(res.asn || res.org) && (
            <span>ASN/组织：{[res.asn, res.org].filter(Boolean).join(' ')}</span>
          )}
          {res.google_status_code ? (
            <span className="mono">
              Google: HTTP {res.google_status_code} · {res.google_latency_ms}ms
            </span>
          ) : null}
        </div>
        {res.google_final_url && (
          <div
            className={`mono${res.google_redirected_hk ? ' node-kv-danger' : ''}`}
            style={{ fontSize: '0.76rem', wordBreak: 'break-all' }}
          >
            最终 URL：{res.google_final_url}
          </div>
        )}
      </div>
    );
  };

  const selectedProxy = selectedKey ? config.proxies?.[selectedKey] : undefined;
  const switchTargetProxy = switchTargetKey ? config.proxies?.[switchTargetKey] : undefined;

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">代理服务器</h1>
        <div className="header-controls">
          <button
            type="button"
            className="btn"
            onClick={checkAllNodes}
            disabled={entries.length === 0 || anyNodeChecking}
          >
            <Globe size={14} />
            {anyNodeChecking ? 'IP 检测中...' : '全部 IP 检测'}
          </button>
          <button type="button" className="btn" onClick={testAll} disabled={entries.length === 0}>
            <Activity size={14} />
            全部测速
          </button>
          <button type="button" className="btn btn-primary" onClick={openAdd}>
            <Plus size={15} />
            添加代理
          </button>
        </div>
      </div>

      <div className="table-scroll">
        {entries.length === 0 ? (
          <div className="empty-state">
            <strong>尚未配置上游代理服务器</strong>
            <span>点击「添加代理」填入本地 SOCKS5 或 HTTP 代理端口（例如 127.0.0.1:7890）。</span>
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: '16%' }}>通道名称</th>
                <th style={{ width: '7%' }}>协议</th>
                <th style={{ width: '15%' }}>地址与端口</th>
                <th style={{ width: '11%' }}>认证</th>
                <th style={{ width: '17%' }}>端到端探测（期望 204）</th>
                <th style={{ width: '16%' }}>节点 IP / Google 状态</th>
                <th style={{ width: 276 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(([key, p]) => {
                const res = results[key];
                const isBusy = !!testing[key];
                const nodeRes = nodeResults[key];
                const isNodeBusy = !!nodeChecking[key];
                const isSelected = selectedKey === key;
                const usageInfo = usageByKey[key];
                const usage = usageInfo?.usage;
                const isAllPrimary = !!usageInfo?.isAllPrimary;
                return (
                  <tr
                    key={key}
                    className={`node-row-clickable${isSelected ? ' node-row-selected' : ''}`}
                    onClick={() => setSelectedKey((prev) => (prev === key ? null : key))}
                  >
                    <td>
                      <div className="proxy-name-cell" title={usageInfo?.tooltip}>
                        <strong>{key}</strong>
                        {usage && usage.totalReferences > 0 && (
                          <div className="proxy-usage-tags">
                            {isAllPrimary ? (
                              <span className="proxy-usage-tag proxy-usage-tag-primary">当前主力</span>
                            ) : (
                              <>
                                {usage.isDefaultProxy && (
                                  <span className="proxy-usage-tag proxy-usage-tag-accent">默认</span>
                                )}
                                {usage.isSystemDNSProxy && (
                                  <span className="proxy-usage-tag proxy-usage-tag-accent">
                                    {usage.isSystemDNSAutoEffective ? 'DNS(自动)' : 'DNS'}
                                  </span>
                                )}
                                {usage.activeRuleCount > 0 && (
                                  <span className="proxy-usage-tag">规则×{usage.activeRuleCount}</span>
                                )}
                                {usage.profileCount > 0 && (
                                  <span className="proxy-usage-tag">方案×{usage.profileCount}</span>
                                )}
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    </td>
                    <td className="mono">{p.type.toUpperCase()}</td>
                    <td className="mono">{p.address}</td>
                    <td style={{ color: 'var(--text-secondary)' }}>
                      {p.username || p.password_set
                        ? `${p.username || '(无用户名)'}${p.password_set ? ' · 已设加密密码' : ''}`
                        : '无认证'}
                    </td>
                    <td>
                      {isBusy ? (
                        <span style={{ color: 'var(--text-muted)' }}>正在探测...</span>
                      ) : res ? (
                        renderProbeStage(res)
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>未测试</span>
                      )}
                    </td>
                    <td>
                      {isNodeBusy ? (
                        <span style={{ color: 'var(--text-muted)' }}>正在检测...</span>
                      ) : nodeRes ? (
                        renderNodeCell(nodeRes)
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>未检测</span>
                      )}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div style={{ display: 'flex', gap: 4, alignItems: 'center' }}>
                        {isAllPrimary ? (
                          <button
                            type="button"
                            className="btn btn-sm btn-switch-active"
                            disabled
                            title="默认兜底、当前代理规则、系统 DNS 与全部配置方案均已指向此代理"
                          >
                            <Check size={13} />
                            当前主力
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-sm btn-switch-proxy"
                            onClick={() => setSwitchTargetKey(key)}
                            title="一键切换默认代理、代理规则、系统 DNS 与配置方案至此通道"
                          >
                            <ArrowRightLeft size={13} />
                            一键切换
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isBusy}
                          onClick={() => runProbe(key, p)}
                        >
                          测速
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isNodeBusy}
                          onClick={() => runNodeCheck(key, p, true)}
                        >
                          IP检测
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          onClick={() => openEdit(key, p)}
                          title="编辑代理"
                        >
                          <Pencil size={14} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          onClick={() => handleDelete(key)}
                          title="删除代理"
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

      {selectedKey && selectedProxy && (
        <ProxyNodeInspector
          proxyKey={selectedKey}
          proxy={selectedProxy}
          result={nodeResults[selectedKey] || null}
          loading={!!nodeChecking[selectedKey]}
          onRecheck={() => runNodeCheck(selectedKey, selectedProxy, true)}
          onClose={() => setSelectedKey(null)}
        />
      )}

      {switchTargetKey && switchTargetProxy && (
        <ProxySwitchModal
          config={config}
          targetKey={switchTargetKey}
          targetProxy={switchTargetProxy}
          saving={switching}
          onClose={() => {
            if (!switching) setSwitchTargetKey(null);
          }}
          onConfirm={handleConfirmSwitch}
        />
      )}

      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{origKey ? `编辑代理：${origKey}` : '添加代理服务器'}</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setModalOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleSave}>
              <div className="modal-body">
                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">通道名称</label>
                    <input
                      className="input"
                      required
                      placeholder="例如：local_socks5"
                      value={keyName}
                      onChange={(e) => setKeyName(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">协议类型</label>
                    <div className="segmented" style={{ width: 'fit-content' }}>
                      <button
                        type="button"
                        className={proxyType === 'socks5' ? 'active' : ''}
                        onClick={() => setProxyType('socks5')}
                      >
                        SOCKS5
                      </button>
                      <button
                        type="button"
                        className={proxyType === 'http' ? 'active' : ''}
                        onClick={() => setProxyType('http')}
                      >
                        HTTP CONNECT
                      </button>
                    </div>
                  </div>
                </div>

                <div className="form-field">
                  <label className="form-label">服务器地址（Host:Port）</label>
                  <input
                    className="input mono"
                    required
                    placeholder="127.0.0.1:7890"
                    value={address}
                    onChange={(e) => setAddress(e.target.value)}
                  />
                </div>

                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">用户名（可选）</label>
                    <input
                      className="input"
                      placeholder="留空为免认证"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">
                      密码（可选 · Windows DPAPI 加密落盘）
                    </label>
                    <input
                      className="input"
                      type="password"
                      disabled={clearPassword}
                      placeholder={
                        hasSavedPassword ? '已保存加密密码（留空则保持不变）' : '留空为免认证'
                      }
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                    {hasSavedPassword && (
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, marginTop: 6, fontSize: '0.78rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={clearPassword}
                          onChange={(e) => {
                            setClearPassword(e.target.checked);
                            if (e.target.checked) setPassword('');
                          }}
                        />
                        清空已保存的密码
                      </label>
                    )}
                  </div>
                </div>

                {modalTestRes && <div style={{ paddingTop: 4 }}>{renderProbeStage(modalTestRes)}</div>}
                {modalNodeRes && renderModalNodePreview(modalNodeRes)}
              </div>

              <div className="modal-footer">
                <div className="node-modal-footer-left">
                  <button
                    type="button"
                    className="btn"
                    disabled={modalTesting}
                    onClick={handleModalTest}
                  >
                    <Activity size={14} />
                    {modalTesting ? '测速中...' : '测试连通性'}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={modalNodeChecking}
                    onClick={handleModalNodeCheck}
                  >
                    <Globe size={14} />
                    {modalNodeChecking ? 'IP 检测中...' : 'IP 检测'}
                  </button>
                </div>
                <button type="button" className="btn" onClick={() => setModalOpen(false)}>
                  取消
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? '保存中...' : '保存'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
