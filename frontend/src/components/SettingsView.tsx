import React, { useEffect, useMemo, useState } from 'react';
import { Globe, ShieldAlert, ShieldCheck, Wrench } from 'lucide-react';
import type { AppConfig, AppStatus, SystemDNSMode } from '../types';
import { api } from '../api';

interface Props {
  config: AppConfig;
  status: AppStatus;
  onSaveConfig: (cfg: AppConfig, toastMsg: string) => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export const SettingsView: React.FC<Props> = ({
  config,
  status,
  onSaveConfig,
  onToast,
  onError,
}) => {
  const [redirectPort, setRedirectPort] = useState(String(config.redirect_port));
  const [bypassPrivate, setBypassPrivate] = useState(config.bypass_private_ips);
  const [sniffSNI, setSniffSNI] = useState(config.sniff_sni);
  const [sniffTimeout, setSniffTimeout] = useState(String(config.sniff_timeout_ms));
  const [logLevel, setLogLevel] = useState(config.log_level);
  const [closeToTray, setCloseToTray] = useState(config.close_to_tray !== false);
  const [disableSysProxy, setDisableSysProxy] = useState(!!config.disable_system_proxy);
  const [restoreSysProxy, setRestoreSysProxy] = useState(config.restore_system_proxy_on_stop !== false);
  const [blockQUIC, setBlockQUIC] = useState(config.block_quic_for_proxy !== false);
  const [blockUDP, setBlockUDP] = useState(config.block_udp_for_proxy !== false);
  const [proxyDNS, setProxyDNS] = useState(config.proxy_dns_for_proxy !== false);
  const [dnsUpstream, setDnsUpstream] = useState(
    config.dns_upstream || 'https://cloudflare-dns.com/dns-query'
  );
  const [systemDNSMode, setSystemDNSMode] = useState<SystemDNSMode>(config.system_dns_mode || 'split');
  const [systemDNSProxy, setSystemDNSProxy] = useState(config.system_dns_proxy || '');
  const [directDomainsText, setDirectDomainsText] = useState(
    (config.system_dns_direct_domains || []).join(', ')
  );
  const [saving, setSaving] = useState(false);
  const [cleaning, setCleaning] = useState(false);

  const proxyKeys = useMemo(() => Object.keys(config.proxies || {}).sort(), [config.proxies]);

  useEffect(() => {
    setRedirectPort(String(config.redirect_port));
    setBypassPrivate(config.bypass_private_ips);
    setSniffSNI(config.sniff_sni);
    setSniffTimeout(String(config.sniff_timeout_ms));
    setLogLevel(config.log_level);
    setCloseToTray(config.close_to_tray !== false);
    setDisableSysProxy(!!config.disable_system_proxy);
    setRestoreSysProxy(config.restore_system_proxy_on_stop !== false);
    setBlockQUIC(config.block_quic_for_proxy !== false);
    setBlockUDP(config.block_udp_for_proxy !== false);
    setProxyDNS(config.proxy_dns_for_proxy !== false);
    setDnsUpstream(config.dns_upstream || 'https://cloudflare-dns.com/dns-query');
    setSystemDNSMode(config.system_dns_mode || 'split');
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
          close_to_tray: closeToTray,
          disable_system_proxy: disableSysProxy,
          restore_system_proxy_on_stop: restoreSysProxy,
          block_quic_for_proxy: blockQUIC,
          block_udp_for_proxy: blockUDP,
          proxy_dns_for_proxy: proxyDNS,
          dns_upstream: cleanedDNS || 'https://cloudflare-dns.com/dns-query',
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

  const handleRelaunchAdmin = async () => {
    try {
      await api.relaunchAdmin();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleEmergencyCleanup = async () => {
    setCleaning(true);
    try {
      await api.emergencyCleanup();
      onToast('已停止拦截引擎并清理 WinDivert 驱动服务');
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setCleaning(false);
    }
  };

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
            <h2>系统代理接管与浏览器优化</h2>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Globe size={15} color={status.sys_proxy_enabled ? 'var(--amber)' : 'var(--emerald)'} />
                  当前 Windows 系统代理状态
                </div>
                <div className="setting-desc mono">
                  {status.sys_proxy_enabled
                    ? `已开启 (${status.sys_proxy_server || '手动代理'})`
                    : '已关闭（浏览器与系统应用默认直连，由 Mini-Proxifier 规则表统一接管）'}
                  {status.sys_proxy_guard_active &&
                    ` · 接管守卫运行中（已压制外部改写 ${status.sys_proxy_suppressed} 次）`}
                </div>
              </div>
              <span className={`tag ${status.sys_proxy_guard_active ? 'tag-proxy' : status.sys_proxy_enabled ? 'tag-warn' : 'tag-direct'}`}>
                {status.sys_proxy_guard_active
                  ? '接管守卫中'
                  : status.sys_proxy_enabled
                  ? '系统代理开启'
                  : '系统直连'}
              </span>
            </div>

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">自动禁用系统代理（接管模式）</div>
                <div className="setting-desc">
                  引擎启动后自动关闭 Windows「使用代理服务器」并实时守卫注册表，防止上游代理软件启动时重新勾上；便于将全部进程分流统一收口在 Mini-Proxifier 规则表中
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
                <div className="setting-name">停止或退出时恢复原系统代理</div>
                <div className="setting-desc">
                  关闭接管模式、停止引擎或退出程序时，如果启动前 Windows 系统代理原本是开启状态，则自动将其还原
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
                <div className="setting-name">对代理进程自动阻断 UDP 443（QUIC）</div>
                <div className="setting-desc">
                  自动丢弃命中代理或阻断规则进程的 UDP 443 流量，让 Chrome / Electron 秒级无感回退至 TCP 443 走代理与 SNI 域名分流；直连进程（如 Edge）保持原生 HTTP/3 不受影响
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
                <div className="setting-name">对代理进程阻断公网 UDP（防 WebRTC 泄露）</div>
                <div className="setting-desc">
                  丢弃命中代理或阻断规则进程的非 DNS 公网 UDP 流量（如 WebRTC STUN/TURN 3478/19302 等端口），彻底阻止真实 IPv4/IPv6 通过 WebRTC 直连泄露；局域网内网与直连进程不受影响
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
                <div className="setting-name">对代理进程接管 DNS（防 DNS 泄露）</div>
                <div className="setting-desc">
                  拦截命中代理规则进程的出站 UDP/TCP 53 DNS 查询（含运营商与路由器 DNS），直接经由其匹配代理以 TCP 转发至远程上游 DNS 解析并回注响应；直连进程保持本机 DNS 零介入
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
                  推荐使用 <strong>https://cloudflare-dns.com/dns-query</strong>（DoH 443 端口复用长连接，可防止上游代理劫持 53 端口）；也兼容传统 TCP DNS 如 1.1.1.1:53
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

            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">系统 DNS 服务（Windows Dnscache / svchost.exe）防泄露</div>
                <div className="setting-desc">
                  解决 Go / Electron / Git / SSH / Steam 等桌面进程通过系统服务解析域名导致的本地 DNS 泄露：
                  <strong>智能分流</strong>仅放行国内常见与局域网后缀走本地 DNS，其余全部走代理远程解析；
                  <strong>全部代理</strong>则 100% 走远程 DNS 零本地查询
                </div>
              </div>
              <div className="segmented">
                {(
                  [
                    ['off', '关闭'],
                    ['split', '智能分流 (推荐)'],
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
                <div className="setting-name">系统 DNS 代理通道</div>
                <div className="setting-desc">
                  接管 Windows Dnscache 查询时使用的上游代理节点（留空则自动选用默认代理或首个可用代理）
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
                  <div className="setting-name">智能分流·国内直连豁免后缀（可选）</div>
                  <div className="setting-desc">
                    逗号分隔域名后缀（如 cn, qq.com, baidu.com）；留空则自动使用内置权威国内后缀表，内网与局域网主机名始终直连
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
            <h2>拦截引擎与流量识别</h2>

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
                <div className="setting-name">局域网与私网地址自动直连</div>
                <div className="setting-desc">
                  绕过 127.0.0.1、10.x、172.16.x、192.168.x 等内网目标，彻底避免回环死循环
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
                  自动从首包提取明文域名交给上游代理远程解析 DNS，彻底绕开本地 DNS 污染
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
                <div className="setting-name">日志详细程度</div>
                <div className="setting-desc">调试模式会额外记录每一条直连（DIRECT）明细</div>
              </div>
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
            </div>
          </section>

          <section className="settings-section">
            <h2>桌面窗口与系统托盘</h2>
            <div className="setting-row">
              <div className="setting-info">
                <div className="setting-name">点击关闭按钮时最小化到系统托盘</div>
                <div className="setting-desc">
                  隐藏主窗口并在右下角托盘静默运行；需要彻底退出并卸载驱动时，可右键托盘图标选择「退出并卸载驱动」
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
                PID {status.pid} · 驱动文件 {status.windivert_ready ? 'WinDivert.dll + WinDivert64.sys 已就绪' : '缺失驱动文件'}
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
              <div className="setting-name">配置文件与日志位置</div>
              <div className="setting-desc mono">
                配置：{status.config_path}
                <br />
                日志：{status.log_path || '未启用文件落盘'}
              </div>
            </div>
          </div>

          <div className="setting-row">
            <div className="setting-info">
              <div className="setting-name">WinDivert 驱动急救卸载</div>
              <div className="setting-desc">
                立即停止拦截引擎并调用系统服务管理器卸载残留 WinDivert 驱动，无需重启电脑即可恢复默认网络栈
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
