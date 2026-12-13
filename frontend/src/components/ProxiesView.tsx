import React, { useMemo, useState } from 'react';
import { Activity, Pencil, Plus, Trash2, X } from 'lucide-react';
import type { AppConfig, ProxyConfig, ProxyTestResult } from '../types';
import { api } from '../api';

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
  const [saving, setSaving] = useState(false);

  const entries = useMemo(
    () => Object.entries(config.proxies || {}).sort(([a], [b]) => a.localeCompare(b)),
    [config.proxies]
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

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">代理服务器</h1>
        <div className="header-controls">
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
                <th style={{ width: '10%' }}>协议</th>
                <th style={{ width: '20%' }}>地址与端口</th>
                <th style={{ width: '16%' }}>认证</th>
                <th style={{ width: '24%' }}>端到端探测（期望 204）</th>
                <th style={{ width: 140 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(([key, p]) => {
                const res = results[key];
                const isBusy = !!testing[key];
                return (
                  <tr key={key}>
                    <td>
                      <strong>{key}</strong>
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
                      <div style={{ display: 'flex', gap: 4 }}>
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
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn"
                  style={{ marginRight: 'auto' }}
                  disabled={modalTesting}
                  onClick={handleModalTest}
                >
                  <Activity size={14} />
                  {modalTesting ? '测速中...' : '测试连通性'}
                </button>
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
