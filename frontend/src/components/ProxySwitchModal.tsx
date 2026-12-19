import React, { useEffect, useMemo, useState } from 'react';
import { ArrowRightLeft, CheckCircle2, Info, X } from 'lucide-react';
import type { AppConfig, ProxyConfig } from '../types';
import {
  DEFAULT_SWITCH_PROXY_OPTIONS,
  previewSwitchProxy,
  type SwitchProxyOptions,
} from '../utils/proxySwitch';

interface Props {
  config: AppConfig;
  targetKey: string;
  targetProxy: ProxyConfig;
  saving: boolean;
  onClose: () => void;
  onConfirm: (options: SwitchProxyOptions) => Promise<void>;
}

function formatSystemDNSMode(mode?: string): string {
  switch (mode) {
    case 'split':
      return '智能分流';
    case 'proxy_all':
      return '全部代理';
    default:
      return '未启用';
  }
}

export const ProxySwitchModal: React.FC<Props> = ({
  config,
  targetKey,
  targetProxy,
  saving,
  onClose,
  onConfirm,
}) => {
  const [options, setOptions] = useState<SwitchProxyOptions>({ ...DEFAULT_SWITCH_PROXY_OPTIONS });

  useEffect(() => {
    setOptions({ ...DEFAULT_SWITCH_PROXY_OPTIONS });
  }, [targetKey]);

  const preview = useMemo(
    () => previewSwitchProxy(config, targetKey, options),
    [config, targetKey, options]
  );

  const toggle = (field: keyof SwitchProxyOptions) => {
    setOptions((prev) => ({ ...prev, [field]: !prev[field] }));
  };

  const renderDefaultBadge = () => {
    if (!preview.defaultProxyApplicable) {
      return <span className="proxy-switch-badge muted">当前默认直连</span>;
    }
    if (!options.includeDefaultProxy) {
      return <span className="proxy-switch-badge muted">保持不变</span>;
    }
    if (preview.defaultProxyChanged) {
      return (
        <span className="proxy-switch-badge accent mono">
          {preview.previousDefaultProxy || '未设置'} → {targetKey}
        </span>
      );
    }
    return <span className="proxy-switch-badge ok">已是目标代理</span>;
  };

  const renderActiveRulesBadge = () => {
    if (preview.activeProxyRulesTotal === 0) {
      return <span className="proxy-switch-badge muted">当前无代理规则</span>;
    }
    if (!options.includeActiveRules) {
      return <span className="proxy-switch-badge muted">保持不变</span>;
    }
    if (preview.activeRulesChanged > 0) {
      return (
        <span className="proxy-switch-badge accent">
          更新 {preview.activeRulesChanged} / {preview.activeProxyRulesTotal} 条
        </span>
      );
    }
    return <span className="proxy-switch-badge ok">全部已是目标代理</span>;
  };

  const renderSystemDNSBadge = () => {
    if (!options.includeSystemDNS) {
      return <span className="proxy-switch-badge muted">保持不变</span>;
    }
    if (preview.systemDNSProxyChanged) {
      return (
        <span className="proxy-switch-badge accent mono">
          {preview.previousSystemDNSProxy || '未设置'} → {targetKey}
        </span>
      );
    }
    return <span className="proxy-switch-badge ok">已是目标代理</span>;
  };

  const renderProfilesBadge = () => {
    if (preview.profilesTotal === 0) {
      return <span className="proxy-switch-badge muted">暂无配置方案</span>;
    }
    if (!options.includeAllProfiles) {
      if (preview.profilesChanged > 0) {
        return <span className="proxy-switch-badge muted">仅同步当前方案</span>;
      }
      return <span className="proxy-switch-badge muted">其余方案保持不变</span>;
    }
    if (preview.profilesChanged > 0) {
      const details: string[] = [];
      if (preview.profileDefaultsChanged > 0) details.push(`${preview.profileDefaultsChanged} 处兜底`);
      if (preview.profileRulesChanged > 0) details.push(`${preview.profileRulesChanged} 条规则`);
      return (
        <span className="proxy-switch-badge accent">
          更新 {preview.profilesChanged} 个方案（{details.join('、')}）
        </span>
      );
    }
    return <span className="proxy-switch-badge ok">全部方案已是目标代理</span>;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving || preview.totalChanges === 0) return;
    await onConfirm(options);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box proxy-switch-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>一键切换代理服务器</h3>
          <button type="button" className="btn btn-ghost btn-icon" onClick={onClose} disabled={saving}>
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            <div className="proxy-switch-target">
              <div className="proxy-switch-target-main">
                <span className="proxy-switch-target-icon">
                  <ArrowRightLeft size={15} />
                </span>
                <div>
                  <div className="proxy-switch-target-title">
                    切换目标：<strong>{targetKey}</strong>
                    <span className="tag tag-proto mono">{targetProxy.type.toUpperCase()}</span>
                  </div>
                  <div className="proxy-switch-target-addr mono">{targetProxy.address}</div>
                </div>
              </div>
              <span className="proxy-switch-target-safe">仅替换代理指向，不改动直连 / 拦截规则</span>
            </div>

            <div className="proxy-switch-options">
              <label className="proxy-switch-option">
                <input
                  type="checkbox"
                  checked={options.includeDefaultProxy}
                  onChange={() => toggle('includeDefaultProxy')}
                  disabled={saving}
                />
                <div className="proxy-switch-option-body">
                  <div className="proxy-switch-option-top">
                    <span className="proxy-switch-option-title">默认兜底代理</span>
                    {renderDefaultBadge()}
                  </div>
                  <div className="proxy-switch-option-desc">
                    白名单模式下未命中直连规则的进程默认走此代理（default_proxy）
                  </div>
                </div>
              </label>

              <label className="proxy-switch-option">
                <input
                  type="checkbox"
                  checked={options.includeActiveRules}
                  onChange={() => toggle('includeActiveRules')}
                  disabled={saving}
                />
                <div className="proxy-switch-option-body">
                  <div className="proxy-switch-option-top">
                    <span className="proxy-switch-option-title">当前生效的分流规则</span>
                    {renderActiveRulesBadge()}
                  </div>
                  <div className="proxy-switch-option-desc">
                    将当前规则列表中动作为「走代理」的条目统一指向目标通道
                  </div>
                </div>
              </label>

              <label className="proxy-switch-option">
                <input
                  type="checkbox"
                  checked={options.includeSystemDNS}
                  onChange={() => toggle('includeSystemDNS')}
                  disabled={saving}
                />
                <div className="proxy-switch-option-body">
                  <div className="proxy-switch-option-top">
                    <span className="proxy-switch-option-title">系统 DNS 代理通道</span>
                    {renderSystemDNSBadge()}
                  </div>
                  <div className="proxy-switch-option-desc">
                    系统 DNS DoH 上游查询所用通道（当前系统 DNS 模式：{formatSystemDNSMode(config.system_dns_mode)}）
                  </div>
                </div>
              </label>

              <label className={`proxy-switch-option${preview.profilesTotal === 0 ? ' is-disabled' : ''}`}>
                <input
                  type="checkbox"
                  checked={options.includeAllProfiles}
                  onChange={() => toggle('includeAllProfiles')}
                  disabled={saving || preview.profilesTotal === 0}
                />
                <div className="proxy-switch-option-body">
                  <div className="proxy-switch-option-top">
                    <span className="proxy-switch-option-title">
                      同步更新全部配置方案（共 {preview.profilesTotal} 个）
                    </span>
                    {renderProfilesBadge()}
                  </div>
                  <div className="proxy-switch-option-desc">
                    一并更新所有已保存方案中的兜底代理与代理规则，避免切换方案时回退到旧代理
                  </div>
                </div>
              </label>
            </div>

            {preview.totalChanges > 0 ? (
              <div className="proxy-switch-summary">
                <Info size={15} />
                <span>
                  本次将同步更新 <strong>{preview.totalChanges}</strong> 处代理引用，保存后立即热生效。
                </span>
              </div>
            ) : (
              <div className="proxy-switch-summary ok">
                <CheckCircle2 size={15} />
                <span>所选范围内均已指向「{targetKey}」，无需额外修改。</span>
              </div>
            )}
          </div>

          <div className="modal-footer">
            <button type="button" className="btn" onClick={onClose} disabled={saving}>
              取消
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={saving || preview.totalChanges === 0}
            >
              <ArrowRightLeft size={14} />
              {saving ? '切换中...' : '确认一键切换'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
