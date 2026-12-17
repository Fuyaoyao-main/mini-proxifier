import React, { useEffect, useState } from 'react';
import { Check, Copy, Globe, RefreshCw, X } from 'lucide-react';
import type { ProxyConfig, ProxyNodeCheckResult, ProxyNodeStatus } from '../types';
export interface NodeStatusMeta {
  label: string;
  badgeClass: string;
  summaryClass: string;
}
export function getNodeStatusMeta(status: ProxyNodeStatus): NodeStatusMeta {
  if (status === 'ok') return { label: '正常', badgeClass: 'node-badge node-badge-ok', summaryClass: 'node-summary-banner node-summary-ok' };
  if (status === 'abnormal') return { label: '异常(跳转HK)', badgeClass: 'node-badge node-badge-abnormal', summaryClass: 'node-summary-banner node-summary-abnormal' };
  if (status === 'warn') return { label: '受限', badgeClass: 'node-badge node-badge-warn', summaryClass: 'node-summary-banner node-summary-warn' };
  return { label: '失败', badgeClass: 'node-badge node-badge-error', summaryClass: 'node-summary-banner node-summary-error' };
}
function isHKURL(raw: string): boolean {
  try {
    const h = new URL(raw).hostname.toLowerCase().replace(/\.$/, '');
    return h === 'google.com.hk' || h.endsWith('.google.com.hk');
  } catch {
    return raw.toLowerCase().includes('google.com.hk');
  }
}
function formatLocation(res: ProxyNodeCheckResult): string {
  const parts = [res.country, res.region !== res.country ? res.region : '', res.city !== res.region && res.city !== res.country ? res.city : ''].filter(Boolean);
  const cc = res.country_code ? `[${res.country_code}]` : '';
  const tz = res.timezone ? ` (${res.timezone})` : '';
  const combined = [parts.join(' · '), cc].filter(Boolean).join(' ');
  return combined ? `${combined}${tz}` : '—';
}
function formatASNAndOrg(res: ProxyNodeCheckResult): string {
  const parts = [res.asn, res.org, res.isp && res.isp !== res.org ? res.isp : ''].filter(Boolean);
  return parts.length > 0 ? parts.join(' · ') : '—';
}
interface Props {
  proxyKey: string;
  proxy: ProxyConfig;
  result: ProxyNodeCheckResult | null;
  loading: boolean;
  onRecheck: () => void;
  onClose: () => void;
}
export const ProxyNodeInspector: React.FC<Props> = ({ proxyKey, proxy, result, loading, onRecheck, onClose }) => {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    setCopied(false);
  }, [proxyKey, result?.exit_ip, result?.checked_at_ms]);
  const handleCopyIP = async () => {
    if (!result?.exit_ip) return;
    try {
      await navigator.clipboard.writeText(result.exit_ip);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard error
    }
  };
  const meta = result ? getNodeStatusMeta(result.node_status) : null;
  return (
    <div className="node-inspector">
      <div className="node-inspector-header">
        <div className="node-inspector-title">
          <Globe size={15} />
          <span>节点详情：{proxyKey}</span>
          <span className="node-inspector-addr mono">{proxy.type.toUpperCase()} · {proxy.address}</span>
          {loading ? (
            <span className="node-badge node-badge-muted">检测中...</span>
          ) : meta ? (
            <span className={meta.badgeClass}>{meta.label}</span>
          ) : (
            <span className="node-badge node-badge-muted">未检测</span>
          )}
        </div>
        <div className="node-inspector-actions">
          <button type="button" className="btn btn-sm" disabled={loading} onClick={onRecheck}>
            <RefreshCw size={13} />
            {loading ? '检测中...' : '重新检测'}
          </button>
          <button type="button" className="btn btn-ghost btn-icon" onClick={onClose} title="关闭详情面板">
            <X size={15} />
          </button>
        </div>
      </div>
      <div className="node-inspector-body">
        {loading && !result ? (
          <div className="node-inspector-empty">正在通过代理通道检测出口 IP 及 Google 重定向状态...</div>
        ) : !result ? (
          <div className="node-inspector-empty">尚未检测该节点，点击右上角「重新检测」开始。</div>
        ) : (
          <>
            <div className={meta ? meta.summaryClass : 'node-summary-banner'}>{result.summary}</div>
            <div className="node-inspector-grid">
              <div className="node-kv">
                <span className="node-kv-label">出口 IP</span>
                <div className="node-kv-value mono">
                  {result.exit_ip ? (
                    <>
                      <span>{result.exit_ip}</span>
                      <button type="button" className="node-copy-btn" onClick={handleCopyIP} title="复制出口 IP">
                        {copied ? <Check size={12} /> : <Copy size={12} />}
                        {copied ? '已复制' : '复制'}
                      </button>
                    </>
                  ) : (
                    <span style={{ color: 'var(--text-muted)' }}>
                      {result.ip_error ? `查询失败 (${result.ip_error})` : '未获取到'}
                    </span>
                  )}
                </div>
              </div>
              <div className="node-kv">
                <span className="node-kv-label">地理位置</span>
                <div className="node-kv-value">{formatLocation(result)}</div>
              </div>
              <div className="node-kv">
                <span className="node-kv-label">ASN / 运营商{result.ip_source ? `（${result.ip_source}）` : ''}</span>
                <div className="node-kv-value">{formatASNAndOrg(result)}</div>
              </div>
              <div className="node-kv">
                <span className="node-kv-label">Google 状态码 / 耗时</span>
                <div className="node-kv-value mono">
                  {result.google_error ? (
                    <span className="node-kv-danger">{result.google_error}</span>
                  ) : (
                    <span>{result.google_status_code ? `HTTP ${result.google_status_code}` : '—'} · {result.google_latency_ms}ms（总 {result.total_ms}ms）</span>
                  )}
                </div>
              </div>
              <div className="node-kv">
                <span className="node-kv-label">Google 识别地区</span>
                <div className="node-kv-value">{result.google_region_hint || '—'}</div>
              </div>
              <div className="node-kv">
                <span className="node-kv-label">Google 最终 URL</span>
                <div className={`node-kv-value mono${result.google_redirected_hk ? ' node-kv-danger' : ''}`}>
                  {result.google_final_url || '—'}
                </div>
              </div>
            </div>
            {result.google_redirect_chain && result.google_redirect_chain.length > 0 && (
              <div className="node-chain-box">
                <span className="node-kv-label">Google 重定向链路（{result.google_redirect_chain.length} 跳）</span>
                <ol className="node-chain-list mono">
                  {result.google_redirect_chain.map((hop, idx) => {
                    const hk = isHKURL(hop);
                    return (
                      <li key={`${idx}-${hop}`} className={hk ? 'node-chain-item node-chain-item-hk' : 'node-chain-item'}>
                        {hop}{hk ? ' [google.com.hk]' : ''}
                      </li>
                    );
                  })}
                </ol>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
