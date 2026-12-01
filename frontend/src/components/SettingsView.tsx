import React, { useEffect, useState } from 'react';
import { ShieldAlert, ShieldCheck, Wrench } from 'lucide-react';
import type { AppConfig, AppStatus } from '../types';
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
  const [saving, setSaving] = useState(false);
  const [cleaning, setCleaning] = useState(false);

  useEffect(() => {
    setRedirectPort(String(config.redirect_port));
    setBypassPrivate(config.bypass_private_ips);
    setSniffSNI(config.sniff_sni);
    setSniffTimeout(String(config.sniff_timeout_ms));
    setLogLevel(config.log_level);
    setCloseToTray(config.close_to_tray !== false);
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
