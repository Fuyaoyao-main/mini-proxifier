import React, { useEffect, useMemo, useState } from 'react';
import { Globe, ShieldAlert, ShieldCheck, Trash2, Wrench } from 'lucide-react';
import type {
  AppConfig,
  AppStatus,
  CleanupResult,
  DoHFailoverPolicy,
  SystemDNSMode,
  UnresolvedOwnerPolicy,
} from '../types';
import { api, formatBytes } from '../api';

interface Props {
  config: AppConfig;
  status: AppStatus;
  onSaveConfig: (cfg: AppConfig, toastMsg: string) => Promise<void>;
  onClearDiskLogs: () => Promise<void>;
  onStatusUpdate: (st: AppStatus) => void;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export const SettingsView: React.FC<Props> = ({
  config,
  status,
  onSaveConfig,
  onClearDiskLogs,
  onStatusUpdate,
  onToast,
  onError,
}) => {
  const [redirectPort, setRedirectPort] = useState(String(config.redirect_port));
  const [bypassPrivate, setBypassPrivate] = useState(config.bypass_private_ips);
  const [sniffSNI, setSniffSNI] = useState(config.sniff_sni);
  const [sniffTimeout, setSniffTimeout] = useState(String(config.sniff_timeout_ms));
  const [logLevel, setLogLevel] = useState(config.log_level);
  const [persistConnLogs, setPersistConnLogs] = useState(Boolean(config.persist_connection_logs));
  const [closeToTray, setCloseToTray] = useState(config.close_to_tray !== false);
  const [disableSysProxy, setDisableSysProxy] = useState(!!config.disable_system_proxy);
  const [restoreSysProxy, setRestoreSysProxy] = useState(config.restore_system_proxy_on_stop !== false);
  const [blockQUIC, setBlockQUIC] = useState(config.block_quic_for_proxy !== false);
  const [blockUDP, setBlockUDP] = useState(config.block_udp_for_proxy !== false);
  const [proxyDNS, setProxyDNS] = useState(config.proxy_dns_for_proxy !== false);
  const [unresolvedPolicy, setUnresolvedPolicy] = useState<UnresolvedOwnerPolicy>(
    config.unresolved_owner_policy || 'direct'
  );
  const [strictDualStack, setStrictDualStack] = useState(Boolean(config.strict_dual_stack));
  const [dnsUpstream, setDnsUpstream] = useState(
    config.dns_upstream || 'https://cloudflare-dns.com/dns-query'
  );
  const [dohFailoverPolicy, setDohFailoverPolicy] = useState<DoHFailoverPolicy>(
    config.doh_failover_policy || 'same_provider'
  );
  const [systemDNSMode, setSystemDNSMode] = useState<SystemDNSMode>(config.system_dns_mode || 'off');
  const [systemDNSProxy, setSystemDNSProxy] = useState(config.system_dns_proxy || '');
  const [directDomainsText, setDirectDomainsText] = useState(
    (config.system_dns_direct_domains || []).join(', ')
  );
  const [saving, setSaving] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [lastCleanup, setLastCleanup] = useState<CleanupResult | null>(null);

  const proxyKeys = useMemo(() => Object.keys(config.proxies || {}).sort(), [config.proxies]);

  useEffect(() => {
    setRedirectPort(String(config.redirect_port));
    setBypassPrivate(config.bypass_private_ips);
    setSniffSNI(config.sniff_sni);
    setSniffTimeout(String(config.sniff_timeout_ms));
    setLogLevel(config.log_level);
    setPersistConnLogs(Boolean(config.persist_connection_logs));
    setCloseToTray(config.close_to_tray !== false);
    setDisableSysProxy(!!config.disable_system_proxy);
    setRestoreSysProxy(config.restore_system_proxy_on_stop !== false);
    setBlockQUIC(config.block_quic_for_proxy !== false);
    setBlockUDP(config.block_udp_for_proxy !== false);
    setProxyDNS(config.proxy_dns_for_proxy !== false);
    setUnresolvedPolicy(config.unresolved_owner_policy || 'direct');
    setStrictDualStack(Boolean(config.strict_dual_stack));
    setDnsUpstream(config.dns_upstream || 'https://cloudflare-dns.com/dns-query');
    setDohFailoverPolicy(config.doh_failover_policy || 'same_provider');
    setSystemDNSMode(config.system_dns_mode || 'off');
    setSystemDNSProxy(config.system_dns_proxy || '');
    setDirectDomainsText((config.system_dns_direct_domains || []).join(', '));
  }, [config]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const portNum = Number(redirectPort);
    const timeoutNum = Number(sniffTimeout);
    if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      onError('透明转发端口需在 1024 到 65535 之间');
      return;
    }
    if (!Number.isInteger(timeoutNum) || timeoutNum < 20 || timeoutNum > 5000) {
      onError('SNI 嗅探超时需在 20 到 5000 毫秒之间');
      return;
    }
    const cleanedDNS = dnsUpstream.trim();
    if (systemDNSMode !== 'off' && proxyKeys.length === 0) {
      onError('开启 Windows 共享 DNS 接管（智能分流/全部代理）前，请先至少配置一个可用代理节点');
      return;
    }
    if ((proxyDNS || systemDNSMode !== 'off') && !cleanedDNS) {
      onError('请填写有效的远程上游 DNS 地址（如 https://cloudflare-dns.com/dns-query 或 1.1.1.1:53）');
      return;
    }
    const directDomains = directDomainsText
      .split(/[,;\n\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    setSaving(true);
    try {
      const portChanged = status.engine_running && portNum !== config.redirect_port;
      await onSaveConfig(
        {
          ...config,
          redirect_port: portNum,
          bypass_private_ips: bypassPrivate,
          sniff_sni: sniffSNI,
          sniff_timeout_ms: timeoutNum,
          log_level: logLevel,
          persist_connection_logs: persistConnLogs,
          close_to_tray: closeToTray,
          disable_system_proxy: disableSysProxy,
          restore_system_proxy_on_stop: restoreSysProxy,
          block_quic_for_proxy: blockQUIC,
          block_udp_for_proxy: blockUDP,
          proxy_dns_for_proxy: proxyDNS,
          unresolved_owner_policy: unresolvedPolicy,
          strict_dual_stack: strictDualStack,
          dns_upstream: cleanedDNS || 'https://cloudflare-dns.com/dns-query',
          doh_failover_policy: dohFailoverPolicy,
          system_dns_mode: systemDNSMode,
          system_dns_proxy: systemDNSProxy,
          system_dns_direct_domains: directDomains.length > 0 ? directDomains : undefined,
        },
        portChanged ? '设置已保存（转发端口变更需重启引擎生效）' : '系统设置已保存并实时生效'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleEnableTimedDiagnostic = async () => {
    const until = Date.now() + 15 * 60 * 1000;
    try {
      await onSaveConfig(
        { ...config, diagnostic_until_ms: until },
        '已临时开启 15 分钟磁盘明细诊断日志（到期自动停止写入访问目标）'
      );
    } catch {
      // handled by onSaveConfig
    }
  };

  const handleRelaunchAdmin = async () => {
    try {
      await api.relaunchAdmin();
      onToast('已发起管理员提权重启，等待新实例确认就绪...');
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleEmergencyCleanup = async () => {
    setCleaning(true);
    setLastCleanup(null);
    try {
      const res = await api.emergencyCleanup();
      if (res.status) {
        onStatusUpdate(res.status);
      }
      if (res.cleanup) {
        setLastCleanup(res.cleanup);
      }
      if (res.ok) {
        onToast(res.output || '拦截引擎已停止且 WinDivert 驱动服务已确认注销');
      } else {
        onError(res.error || res.output || '驱动清理未完全成功，请查看具体失败步骤');
      }
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setCleaning(false);
    }
  };

  const diagnosticActive =
    Boolean(config.diagnostic_until_ms) && (config.diagnostic_until_ms || 0) > Date.now();

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">系统设置</h1>
        <div className="header-controls">
          <button type="submit" form="settings-form" className="btn btn-primary" disabled={saving}>
            {saving ? '保存中...' : '保存设置'}
          </button>
        </div>
      </div>

      <div className="settings-scroll">
        <form id="settings-form" onSubmit={handleSave}>
          <section className="settings-section">
            <h2>Windows 手动代理守卫与协议防泄露</h2>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Globe size={15} color={status.sys_proxy_enabled ? 'var(--amber)' : 'var(--emerald)'} />
                  当前 Windows 手动代理开关（HKCU ProxyEnable）状态
                </div>
                <div className="setting-desc mono">
                  {status.sys_proxy_enabled
                    ? `已开启 (${status.sys_proxy_server || '手动代理'})`
                    : '已关闭（不使用 Windows WinINet 手动代理开关）'}
                  {status.sys_proxy_guard_active &&
                    ` · 守卫运行中（已压制外部改写 ${status.sys_proxy_suppressed} 次）`}
                  {status.sys_proxy_conflict && ` · 冲突提示：${status.sys_proxy_conflict}`}
                  {status.sys_proxy_error && ` · 错误：${status.sys_proxy_error}`}
                </div>
              </div>
              <span className={`tag ${status.sys_proxy_guard_active ? 'tag-proxy' : status.sys_proxy_enabled ? 'tag-warn' : 'tag-direct'}`}>
                {status.sys_proxy_guard_active
                  ? '守卫运行中'
                  : status.sys_proxy_enabled
                  ? '手动代理开启'
                  : '手动代理关闭'}
              </span>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">自动禁用 Windows 手动代理开关（守卫模式）</div>
                <div className="setting-desc">
                  仅作用于 Windows「手动代理服务器开关（ProxyEnable）」（不修改 PAC 自动脚本或网卡配置）。引擎确认收包就绪并完成注册表监听注册后，才会关闭该开关，防止上游代理客户端重启时重新勾上。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={disableSysProxy}
                  onChange={(e) => setDisableSysProxy(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row" style={{ opacity: disableSysProxy ? 1 : 0.55 }}>
              <div className="setting-info">
                <div className="setting-name">停止或退出时恢复原手动代理开关</div>
                <div className="setting-desc">
                  仅在本次由 Mini-Proxifier 关闭且期间 ProxyServer 未被其他程序改写时自动恢复；若检测到外部并发修改了代理服务器地址，将给出冲突提示而不会盲目重新启用。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={restoreSysProxy}
                  disabled={!disableSysProxy}
                  onChange={(e) => setRestoreSysProxy(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">对代理进程阻断 UDP 443（QUIC）</div>
                <div className="setting-desc">
                  仅对命中「代理」动作的进程丢弃公网 UDP 443，促使浏览器回退至 TCP 443 走代理与 SNI 嗅探（显式「阻断」规则始终生效，不受此开关关闭影响）。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={blockQUIC}
                  onChange={(e) => setBlockQUIC(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">对代理进程阻断公网非 DNS UDP（缓解 WebRTC 泄露）</div>
                <div className="setting-desc">
                  对命中「代理」动作的进程丢弃公网非 53 UDP（如 STUN/TURN 3478/19302），降低 WebRTC UDP 直连泄露风险；局域网控制协议与直连规则进程放行（显式「阻断」规则始终优先）。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={blockUDP}
                  onChange={(e) => setBlockUDP(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">对代理进程接管 UDP/TCP 53 DNS</div>
                <div className="setting-desc">
                  拦截命中「代理」规则进程的出站 53 端口 DNS 查询，经匹配代理转发至远程上游 DNS；直连进程继续使用本机原 DNS 服务器。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={proxyDNS}
                  onChange={(e) => setProxyDNS(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row" style={{ opacity: proxyDNS || systemDNSMode !== 'off' ? 1 : 0.55 }}>
              <div className="setting-info">
                <div className="setting-name">远程上游 DNS 服务器（支持 DoH / TCP）</div>
                <div className="setting-desc">
                  默认 <strong>https://cloudflare-dns.com/dns-query</strong>（RFC 8484 DoH，严格校验响应类型与报文边界）；也支持 TCP DNS 如 1.1.1.1:53。当上游代理或远端 DNS 不可达时，被接管的 DNS 查询会超时失败。
                </div>
              </div>
              <input
                className="input mono"
                style={{ width: 290 }}
                type="text"
                disabled={!proxyDNS && systemDNSMode === 'off'}
                placeholder="https://cloudflare-dns.com/dns-query"
                value={dnsUpstream}
                onChange={(e) => setDnsUpstream(e.target.value)}
              />
            </div>

            <div className="setting-row" style={{ opacity: (proxyDNS || systemDNSMode !== 'off') && dnsUpstream.trim().toLowerCase().startsWith('https://') ? 1 : 0.55 }}>
              <div className="setting-info">
                <div className="setting-name">DoH 备用端点故障转移策略</div>
                <div className="setting-desc">
                  仅对已知公共 DoH 生效（企业/自定义私网 DoH 始终仅请求主站，绝不外泄）。默认仅在<strong>同一服务商</strong>备用节点间切换（如 cloudflare-dns.com → 1.1.1.1）；如需允许切换至其他公共 DoH 服务商（如 dns.google），请显式选择第三档。
                </div>
              </div>
              <div className="segmented">
                {(
                  [
                    ['off', '仅主站'],
                    ['same_provider', '同服务商备用（默认）'],
                    ['public', '允许跨服务商公共 DoH'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    disabled={!proxyDNS && systemDNSMode === 'off'}
                    className={dohFailoverPolicy === val ? 'active' : ''}
                    onClick={() => setDohFailoverPolicy(val)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">Windows 共享 DNS 服务（svchost.exe / Dnscache）接管（默认关闭）</div>
                <div className="setting-desc">
                  <strong>影响范围提示</strong>：由于 Windows 共享解析服务无法按原始发起进程区分调用者，开启后会改变<strong>所有使用系统 DNS 服务的应用</strong>的查询去向（经由下方选定代理发往远程上游 DNS；若代理不可用，对应域名解析会受影响）。UDP 与 TCP 回退共用同一逐条域名判定逻辑。
                </div>
              </div>
              <div className="segmented">
                {(
                  [
                    ['off', '关闭（默认）'],
                    ['split', '智能分流'],
                    ['proxy_all', '全部代理'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    className={systemDNSMode === val ? 'active' : ''}
                    onClick={() => setSystemDNSMode(val)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="setting-row" style={{ opacity: systemDNSMode !== 'off' ? 1 : 0.55 }}>
              <div className="setting-info">
                <div className="setting-name">共享 DNS 代理通道</div>
                <div className="setting-desc">
                  接管 Windows Dnscache 查询时使用的上游代理节点（留空则选用默认代理或按名称首项）
                </div>
              </div>
              <select
                className="input"
                style={{ width: 220 }}
                disabled={systemDNSMode === 'off'}
                value={systemDNSProxy}
                onChange={(e) => setSystemDNSProxy(e.target.value)}
              >
                <option value="">自动选择（默认代理 / 首项）</option>
                {proxyKeys.map((k) => (
                  <option key={k} value={k}>
                    {k} ({config.proxies[k].address})
                  </option>
                ))}
              </select>
            </div>

            {systemDNSMode === 'split' && (
              <div className="setting-row">
                <div className="setting-info">
                  <div className="setting-name">智能分流·本地直连豁免后缀（可选）</div>
                  <div className="setting-desc">
                    逗号分隔域名后缀（如 cn, qq.com, baidu.com）；留空则使用内置国内后缀表。单标签主机名与 .lan/.local/.internal 等内网后缀在 UDP 与 TCP 路径下均保持本地直连。
                  </div>
                </div>
                <input
                  className="input mono"
                  style={{ width: 280 }}
                  type="text"
                  placeholder="留空使用内置国内后缀表"
                  value={directDomainsText}
                  onChange={(e) => setDirectDomainsText(e.target.value)}
                />
              </div>
            )}
          </section>

          <section className="settings-section">
            <h2>拦截引擎、归属策略与日志隐私</h2>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">无法解析进程归属（未知 PID）时的处理策略</div>
                <div className="setting-desc">
                  少数极短生命周期连接在首包到达时可能尚未查到所属 PID（累计未归属次数：{status.unresolved_owner_count || 0}）。默认放行直连以保障兼容性；如需更严格约束可改为阻断（注意可能误伤极短连接）。
                </div>
              </div>
              <div className="segmented">
                <button
                  type="button"
                  className={unresolvedPolicy === 'direct' ? 'active' : ''}
                  onClick={() => setUnresolvedPolicy('direct')}
                >
                  直连放行（默认）
                </button>
                <button
                  type="button"
                  className={unresolvedPolicy === 'block' ? 'active' : ''}
                  onClick={() => setUnresolvedPolicy('block')}
                >
                  阻断（严格）
                </button>
              </div>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">严格双栈模式（IPv6 监听失败时拒绝启动）</div>
                <div className="setting-desc">
                  默认关闭：若本机 IPv6 监听不可用，自动把 WinDivert 过滤器收窄为 IPv4-only 并弹出警示，避免 IPv6 流量黑洞；开启后若缺少 IPv6 监听则直接拒绝启动。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={strictDualStack}
                  onChange={(e) => setStrictDualStack(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">本地透明转发端口</div>
                <div className="setting-desc">
                  WinDivert 地址翻转后的本机 TCP 监听端口（默认 38990，修改后需重启引擎生效）
                </div>
              </div>
              <input
                className="input mono"
                style={{ width: 120 }}
                type="number"
                min={1024}
                max={65535}
                value={redirectPort}
                onChange={(e) => setRedirectPort(e.target.value)}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">局域网与私网地址自动直连（代理动作适用）</div>
                <div className="setting-desc">
                  代理动作下自动绕过 127.0.0.1、10.x、172.16.x、192.168.x 等私网目标，避免回环；显式「阻断」规则仍优先执行。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={bypassPrivate}
                  onChange={(e) => setBypassPrivate(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">TLS SNI / HTTP Host 域名嗅探</div>
                <div className="setting-desc">
                  从首包增量提取完整合法域名交给上游代理远程解析 DNS，未确认完整主机名时回退原目标 IP，且完整回放字节。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={sniffSNI}
                  onChange={(e) => setSniffSNI(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">域名嗅探超时（毫秒）</div>
                <div className="setting-desc">
                  对于服务端先发数据的协议（如 SSH），超时后自动降级为目标 IP 透传
                </div>
              </div>
              <input
                className="input mono"
                style={{ width: 120 }}
                type="number"
                min={20}
                max={5000}
                value={sniffTimeout}
                onChange={(e) => setSniffTimeout(e.target.value)}
              />
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">日志详细程度与磁盘隐私保护</div>
                <div className="setting-desc">
                  默认仅将启停、规则摘要、警告与错误写入磁盘（单文件 5MB 自动轮换，最多保留 1 份备份），<strong>不持久记录访问域名</strong>；面板实时日志仅存内存。需要排查问题时可开启 15 分钟限时诊断。
                </div>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 8 }}>
                <div className="segmented">
                  <button
                    type="button"
                    className={logLevel === 'info' ? 'active' : ''}
                    onClick={() => setLogLevel('info')}
                  >
                    标准 (info)
                  </button>
                  <button
                    type="button"
                    className={logLevel === 'debug' ? 'active' : ''}
                    onClick={() => setLogLevel('debug')}
                  >
                    详细 (debug)
                  </button>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <button type="button" className="btn btn-sm" onClick={handleEnableTimedDiagnostic}>
                    {diagnosticActive ? '诊断记录已启用（再续 15 分钟）' : '临时记录访问明细（15 分钟）'}
                  </button>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: '0.78rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={persistConnLogs}
                      onChange={(e) => setPersistConnLogs(e.target.checked)}
                    />
                    长期写盘明细
                  </label>
                </div>
              </div>
            </div>
          </section>

          <section className="settings-section">
            <h2>桌面窗口与系统托盘</h2>
            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">点击关闭按钮时最小化到系统托盘</div>
                <div className="setting-desc">
                  隐藏主窗口并在右下角托盘静默运行；需要彻底退出时，可右键托盘图标选择「退出 Mini-Proxifier」。
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={closeToTray}
                  onChange={(e) => setCloseToTray(e.target.checked)}
                />
                <span className="switch-track" />
              </label>
            </div>
          </section>
        </form>

        <section className="settings-section">
          <h2>运行环境与急救工具</h2>

          <div className="setting-row">
            <div className="setting-info">
              <div className="setting-name" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                {status.is_admin ? (
                  <>
                    <ShieldCheck size={16} color="var(--emerald)" />
                    当前权限：管理员（可加载 WinDivert 驱动）
                  </>
                ) : (
                  <>
                    <ShieldAlert size={16} color="var(--amber)" />
                    当前权限：标准用户（仅编辑与测速模式）
                  </>
                )}
              </div>
              <div className="setting-desc mono">
                PID {status.pid} · 配置版本 已保存 v{status.saved_config_version || status.config_version || 1} / 已生效 v{status.applied_config_version || 0}
                <br />
                驱动状态：{status.windivert_ready ? 'WinDivert.dll + WinDivert64.sys 已就绪（受控绝对路径加载）' : status.windivert_error || '缺失驱动文件'}
                {(status.send_errors || 0) > 0 && (
                  <>
                    <br />
                    发包错误计数：{status.send_errors}（最近：{status.last_send_error}）
                  </>
                )}
              </div>
            </div>
            {!status.is_admin && (
              <button type="button" className="btn btn-primary" onClick={handleRelaunchAdmin}>
                以管理员身份重启
              </button>
            )}
          </div>

          <div className="setting-row">
            <div className="setting-info">
              <div className="setting-name">配置文件与磁盘日志位置</div>
              <div className="setting-desc mono">
                配置：{status.config_path}
                <br />
                日志：{status.log_path || '未启用文件落盘'}（当前占用 {formatBytes(status.disk_log_size_bytes || 0)}）
              </div>
            </div>
            {status.log_path && (
              <button type="button" className="btn" onClick={onClearDiskLogs}>
                <Trash2 size={14} />
                删除磁盘日志
              </button>
            )}
          </div>

          <div className="setting-row">
            <div className="setting-info">
              <div className="setting-name">WinDivert 驱动急救卸载（独立于常规停止）</div>
              <div className="setting-desc">
                常规停止仅释放本程序自身句柄；仅当需要强制停止并注销共享 WinDivert 系统服务时使用此操作。每一步停止、系统代理恢复与服务注销结果均会如实回报，绝不掩盖失败。
                {lastCleanup && (
                  <div className="mono" style={{ marginTop: 6, color: lastCleanup.ok ? 'var(--emerald)' : 'var(--rose)' }}>
                    [{lastCleanup.ok ? '已确认完成' : '存在失败步骤'}] 引擎停止: {lastCleanup.engine_stopped ? 'OK' : `FAIL (${lastCleanup.engine_stop_error || '未知错误'})`} | 系统代理恢复: {lastCleanup.sys_proxy_restored ? 'OK' : lastCleanup.sys_proxy_conflict ? '未自动恢复（外部冲突）' : `FAIL (${lastCleanup.sys_proxy_error || '未知错误'})`} | 驱动停止: {lastCleanup.driver?.stopped ? 'OK' : 'FAIL'} | 驱动注销: {lastCleanup.driver?.deleted ? 'OK' : lastCleanup.driver?.marked_for_delete ? '待删（被占用）' : 'FAIL'}
                  </div>
                )}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-danger"
              disabled={cleaning}
              onClick={handleEmergencyCleanup}
            >
              <Wrench size={14} />
              {cleaning ? '清理中...' : '立即清理驱动'}
            </button>
          </div>
        </section>
      </div>
    </div>
  );
};
