import React, { useMemo, useState } from 'react';
import { Activity, Pencil, Plus, Trash2, X } from 'lucide-react';
import type { AppConfig, ProxyConfig, ProxyTestResult } from '../types';
import { api } from '../api';

interface Props {
  config: AppConfig;
  onSaveConfig: (cfg: AppConfig, toastMsg: string) => Promise<void>;
  onError: (msg: string) => void;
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
      const res = await api.testProxy(proxy);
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
    setModalTestRes(null);
    setModalOpen(true);
  };

  const openEdit = (k: string, p: ProxyConfig) => {
    setOrigKey(k);
    setKeyName(k);
    setProxyType(p.type);
    setAddress(p.address);
    setUsername(p.username || '');
    setPassword(p.password || '');
    setModalTestRes(null);
    setModalOpen(true);
  };

  const handleModalTest = async () => {
    setModalTesting(true);
    setModalTestRes(null);
    try {
      const res = await api.testProxy({
        type: proxyType,
        address: address.trim(),
        username: username.trim(),
        password,
      });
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

    const nextProxies = { ...config.proxies };
    let nextRules = config.rules;
    let nextDefaultProxy = config.default_proxy;

    if (origKey && origKey !== trimmedKey) {
      delete nextProxies[origKey];
      nextRules = config.rules.map((r) => (r.proxy === origKey ? { ...r, proxy: trimmedKey } : r));
      if (nextDefaultProxy === origKey) {
        nextDefaultProxy = trimmedKey;
      }
    }

    nextProxies[trimmedKey] = {
      type: proxyType,
      address: address.trim(),
      username: username.trim(),
      password,
    };

    setSaving(true);
    try {
      await onSaveConfig(
        {
          ...config,
          proxies: nextProxies,
          rules: nextRules,
          default_proxy: nextDefaultProxy,
        },
        `代理服务器「${trimmedKey}」已保存并生效`
      );
      setModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (key: string) => {
    const usedBy = config.rules.filter((r) => r.action === 'proxy' && r.proxy === key);
    if (usedBy.length > 0 || (config.default_action === 'proxy' && config.default_proxy === key)) {
      onError(`代理「${key}」正在被规则引用，请先修改对应规则后再删除`);
      return;
    }
    const nextProxies = { ...config.proxies };
    delete nextProxies[key];
    await onSaveConfig({ ...config, proxies: nextProxies }, `代理服务器「${key}」已删除`);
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
                <th style={{ width: '22%' }}>地址与端口</th>
                <th style={{ width: '12%' }}>认证</th>
                <th style={{ width: '24%' }}>连通性探测（google.com:443）</th>
                <th style={{ width: 150 }}>操作</th>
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
                      {p.username ? `用户 ${p.username}` : '无认证'}
                    </td>
                    <td>
                      {isBusy ? (
                        <span style={{ color: 'var(--text-muted)' }}>正在探测...</span>
                      ) : res ? (
                        res.ok ? (
                          <span className="tag tag-proxy mono">
                            HTTP {res.status_code} · {res.total_ms}ms (TCP {res.tcp_ms}ms)
                          </span>
                        ) : (
                          <span className="tag tag-error" title={res.error}>
                            {res.error}
                          </span>
                        )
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
                      placeholder="例如：nano"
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
                    <label className="form-label">密码（可选）</label>
                    <input
                      className="input"
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  </div>
                </div>

                {modalTestRes && (
                  <div style={{ paddingTop: 4 }}>
                    {modalTestRes.ok ? (
                      <span className="tag tag-proxy mono">
                        连通成功 · HTTP {modalTestRes.status_code} · 延迟 {modalTestRes.total_ms}ms
                      </span>
                    ) : (
                      <span className="tag tag-error">{modalTestRes.error}</span>
                    )}
                  </div>
                )}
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
