import type { AppConfig, Rule, RuleProfile } from '../types';


export type SystemDNSAutoStrategy = 'keep_current' | 'follow_default';
export type SystemDNSProxySource = 'explicit' | 'default_proxy' | 'first_proxy' | 'none';


export interface EffectiveSystemDNSProxy {
  key: string;
  source: SystemDNSProxySource;
}


export interface SwitchProxyOptions {
  includeDefaultProxy: boolean;
  includeActiveRules: boolean;
  includeSystemDNS: boolean;
  includeAllProfiles: boolean;
  systemDNSAutoStrategy?: SystemDNSAutoStrategy;
}


export const DEFAULT_SWITCH_PROXY_OPTIONS: SwitchProxyOptions = {
  includeDefaultProxy: true,
  includeActiveRules: true,
  includeSystemDNS: true,
  includeAllProfiles: true,
  systemDNSAutoStrategy: 'keep_current',
};


export interface ProxyUsageSummary {
  isDefaultProxy: boolean;
  isSystemDNSProxy: boolean;
  isSystemDNSAutoEffective: boolean;
  activeRuleCount: number;
  profileCount: number;
  profileDefaultCount: number;
  profileRuleCount: number;
  totalReferences: number;
}


export interface SwitchProxyPreview {
  targetKey: string;
  options: SwitchProxyOptions;
  defaultProxyApplicable: boolean;
  defaultProxyChanged: boolean;
  previousDefaultProxy: string;
  systemDNSProxyChanged: boolean;
  previousSystemDNSProxy: string;
  systemDNSIsAuto: boolean;
  systemDNSMode: string;
  effectiveSystemDNSBefore: string;
  effectiveSystemDNSAfter: string;
  systemDNSEffectiveChanged: boolean;
  systemDNSPinnedToPrevious: boolean;
  systemDNSAutoFollowDrift: boolean;
  activeProxyRulesTotal: number;
  activeRulesChanged: number;
  profilesTotal: number;
  profilesChanged: number;
  profileDefaultsChanged: number;
  profileRulesChanged: number;
  totalChanges: number;
}


function hasProxyKey(config: AppConfig, key: string): boolean {
  return Boolean(key) && Object.prototype.hasOwnProperty.call(config.proxies || {}, key);
}


export function resolveExistingProxyKey(
  config: AppConfig,
  rawKey: string | undefined
): string | null {
  if (!rawKey) return null;
  if (hasProxyKey(config, rawKey)) {
    return rawKey;
  }
  const trimmed = rawKey.trim();
  if (trimmed && hasProxyKey(config, trimmed)) {
    return trimmed;
  }
  return null;
}


export function resolveEffectiveSystemDNSProxy(config: AppConfig): EffectiveSystemDNSProxy {
  const explicitKey = resolveExistingProxyKey(config, config.system_dns_proxy);
  if (explicitKey !== null) {
    return { key: explicitKey, source: 'explicit' };
  }
  const defaultKey = resolveExistingProxyKey(config, config.default_proxy);
  if (defaultKey !== null) {
    return { key: defaultKey, source: 'default_proxy' };
  }
  const keys = Object.keys(config.proxies || {}).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (keys.length > 0) {
    return { key: keys[0], source: 'first_proxy' };
  }
  return { key: '', source: 'none' };
}


function cloneRule(rule: Rule, nextProxy?: string): Rule {
  const cloned: Rule = {
    ...rule,
    processes: [...(rule.processes || [])],
    ...(rule.ports && rule.ports.length > 0 ? { ports: [...rule.ports] } : {}),
  };
  if (nextProxy !== undefined) {
    cloned.proxy = nextProxy;
  }
  return cloned;
}


function shouldUpdateDefaultProxyField(action: string | undefined, currentProxy: string | undefined): boolean {
  if (action === 'proxy') return true;
  return Boolean(currentProxy && currentProxy.trim() !== '');
}


export function normalizeSwitchProxyOptions(
  options?: Partial<SwitchProxyOptions>
): SwitchProxyOptions {
  return {
    includeDefaultProxy: options?.includeDefaultProxy ?? DEFAULT_SWITCH_PROXY_OPTIONS.includeDefaultProxy,
    includeActiveRules: options?.includeActiveRules ?? DEFAULT_SWITCH_PROXY_OPTIONS.includeActiveRules,
    includeSystemDNS: options?.includeSystemDNS ?? DEFAULT_SWITCH_PROXY_OPTIONS.includeSystemDNS,
    includeAllProfiles: options?.includeAllProfiles ?? DEFAULT_SWITCH_PROXY_OPTIONS.includeAllProfiles,
    systemDNSAutoStrategy:
      options?.systemDNSAutoStrategy === 'follow_default' ? 'follow_default' : 'keep_current',
  };
}


export function getProxyUsageSummary(config: AppConfig, proxyKey: string): ProxyUsageSummary {
  const isDefaultProxy = config.default_action === 'proxy' && config.default_proxy === proxyKey;
  const explicitSystemDNSKey = resolveExistingProxyKey(config, config.system_dns_proxy);
  const isExplicitSystemDNSProxy =
    config.system_dns_proxy === proxyKey ||
    (explicitSystemDNSKey !== null && explicitSystemDNSKey === proxyKey);
  const systemDNSActive = Boolean(config.system_dns_mode && config.system_dns_mode !== 'off');
  const effectiveSystemDNS = resolveEffectiveSystemDNSProxy(config);
  const isSystemDNSAutoEffective =
    systemDNSActive && explicitSystemDNSKey === null && effectiveSystemDNS.key === proxyKey;
  const isSystemDNSProxy = isExplicitSystemDNSProxy || isSystemDNSAutoEffective;


  const activeRuleCount = (config.rules || []).filter(
    (r) => r.action === 'proxy' && r.proxy === proxyKey
  ).length;


  let profileCount = 0;
  let profileDefaultCount = 0;
  let profileRuleCount = 0;


  for (const prof of config.profiles || []) {
    const defHit = prof.default_action === 'proxy' && prof.default_proxy === proxyKey;
    const ruleHits = (prof.rules || []).filter(
      (r) => r.action === 'proxy' && r.proxy === proxyKey
    ).length;
    if (defHit) profileDefaultCount += 1;
    profileRuleCount += ruleHits;
    if (defHit || ruleHits > 0) profileCount += 1;
  }


  const totalReferences =
    (isDefaultProxy ? 1 : 0) +
    (isSystemDNSProxy ? 1 : 0) +
    activeRuleCount +
    profileDefaultCount +
    profileRuleCount;


  return {
    isDefaultProxy,
    isSystemDNSProxy,
    isSystemDNSAutoEffective,
    activeRuleCount,
    profileCount,
    profileDefaultCount,
    profileRuleCount,
    totalReferences,
  };
}


export function applySwitchProxy(
  config: AppConfig,
  targetKey: string,
  options?: Partial<SwitchProxyOptions>
): { nextConfig: AppConfig; preview: SwitchProxyPreview } {
  const key = resolveExistingProxyKey(config, targetKey);
  if (key === null) {
    throw new Error(`目标代理「${targetKey}」不存在，无法切换`);
  }


  const opts = normalizeSwitchProxyOptions(options);


  const prevDefaultProxy = config.default_proxy || '';
  const defaultProxyApplicable = shouldUpdateDefaultProxyField(config.default_action, config.default_proxy);
  const defaultProxyChanged =
    opts.includeDefaultProxy && defaultProxyApplicable && prevDefaultProxy !== key;
  const nextDefaultProxy = defaultProxyChanged ? key : config.default_proxy;


  const prevSystemDNSProxy = config.system_dns_proxy || '';
  const systemDNSMode = config.system_dns_mode || 'off';
  const beforeEff = resolveEffectiveSystemDNSProxy(config);
  const systemDNSIsAuto = !(
    config.system_dns_proxy && resolveExistingProxyKey(config, config.system_dns_proxy) !== null
  );


  let nextSystemDNSProxy = config.system_dns_proxy;
  let systemDNSProxyChanged = false;
  let effectiveSystemDNSBefore = beforeEff.key;
  let effectiveSystemDNSAfter = beforeEff.key;
  let systemDNSEffectiveChanged = false;
  let systemDNSPinnedToPrevious = false;
  let systemDNSAutoFollowDrift = false;


  if (opts.includeSystemDNS) {
    nextSystemDNSProxy = key;
    systemDNSProxyChanged = prevSystemDNSProxy !== key;
    effectiveSystemDNSAfter = key;
    systemDNSEffectiveChanged = beforeEff.key !== key;
  } else {
    const provisionalAfter = resolveEffectiveSystemDNSProxy({
      ...config,
      default_proxy: nextDefaultProxy,
    });
    if (systemDNSIsAuto && beforeEff.key !== '' && provisionalAfter.key !== beforeEff.key) {
      if (opts.systemDNSAutoStrategy === 'follow_default') {
        nextSystemDNSProxy = config.system_dns_proxy;
        effectiveSystemDNSAfter = provisionalAfter.key;
        systemDNSEffectiveChanged = true;
        systemDNSAutoFollowDrift = true;
      } else {
        nextSystemDNSProxy = beforeEff.key;
        effectiveSystemDNSAfter = beforeEff.key;
        systemDNSEffectiveChanged = false;
        systemDNSPinnedToPrevious = true;
      }
    } else {
      nextSystemDNSProxy = config.system_dns_proxy;
      effectiveSystemDNSAfter = provisionalAfter.key;
      systemDNSEffectiveChanged = beforeEff.key !== provisionalAfter.key;
    }
  }


  let activeProxyRulesTotal = 0;
  let activeRulesChanged = 0;
  const nextRules: Rule[] = (config.rules || []).map((rule) => {
    if (rule.action === 'proxy') {
      activeProxyRulesTotal += 1;
      if (opts.includeActiveRules && rule.proxy !== key) {
        activeRulesChanged += 1;
        return cloneRule(rule, key);
      }
    }
    return cloneRule(rule);
  });


  const profiles = config.profiles || [];
  let profilesChanged = 0;
  let profileDefaultsChanged = 0;
  let profileRulesChanged = 0;


  const nextProfiles: RuleProfile[] | undefined = config.profiles
    ? profiles.map((prof) => {
        const isActiveProfile = Boolean(config.active_profile) && prof.name === config.active_profile;
        const updateProfDefault = opts.includeAllProfiles || (isActiveProfile && opts.includeDefaultProxy);
        const updateProfRules = opts.includeAllProfiles || (isActiveProfile && opts.includeActiveRules);


        let profDirty = false;
        let nextProfDefault = prof.default_proxy;


        if (
          updateProfDefault &&
          shouldUpdateDefaultProxyField(prof.default_action, prof.default_proxy) &&
          (prof.default_proxy || '') !== key
        ) {
          nextProfDefault = key;
          profileDefaultsChanged += 1;
          profDirty = true;
        }


        const nextProfRules = (prof.rules || []).map((rule) => {
          if (updateProfRules && rule.action === 'proxy' && rule.proxy !== key) {
            profileRulesChanged += 1;
            profDirty = true;
            return cloneRule(rule, key);
          }
          return cloneRule(rule);
        });


        if (profDirty) {
          profilesChanged += 1;
        }


        return {
          ...prof,
          default_proxy: nextProfDefault,
          rules: nextProfRules,
        };
      })
    : undefined;


  const totalChanges =
    (defaultProxyChanged ? 1 : 0) +
    (systemDNSProxyChanged ? 1 : 0) +
    activeRulesChanged +
    profileDefaultsChanged +
    profileRulesChanged;


  const nextConfig: AppConfig = {
    ...config,
    proxies: { ...(config.proxies || {}) },
    rules: nextRules,
    default_proxy: nextDefaultProxy,
    system_dns_proxy: nextSystemDNSProxy,
    ...(nextProfiles !== undefined ? { profiles: nextProfiles } : {}),
  };


  return {
    nextConfig,
    preview: {
      targetKey: key,
      options: opts,
      defaultProxyApplicable,
      defaultProxyChanged,
      previousDefaultProxy: prevDefaultProxy,
      systemDNSProxyChanged,
      previousSystemDNSProxy: prevSystemDNSProxy,
      systemDNSIsAuto,
      systemDNSMode,
      effectiveSystemDNSBefore,
      effectiveSystemDNSAfter,
      systemDNSEffectiveChanged,
      systemDNSPinnedToPrevious,
      systemDNSAutoFollowDrift,
      activeProxyRulesTotal,
      activeRulesChanged,
      profilesTotal: profiles.length,
      profilesChanged,
      profileDefaultsChanged,
      profileRulesChanged,
      totalChanges,
    },
  };
}


export function previewSwitchProxy(
  config: AppConfig,
  targetKey: string,
  options?: Partial<SwitchProxyOptions>
): SwitchProxyPreview {
  return applySwitchProxy(config, targetKey, options).preview;
}


export function formatSwitchProxySummary(preview: SwitchProxyPreview): string {
  const parts: string[] = [];
  if (preview.defaultProxyChanged) {
    parts.push('默认兜底代理');
  }
  if (preview.systemDNSProxyChanged) {
    parts.push('系统 DNS 代理');
  }
  if (preview.activeRulesChanged > 0) {
    parts.push(`${preview.activeRulesChanged} 条当前代理规则`);
  }
  if (preview.profilesChanged > 0) {
    const sub: string[] = [];
    if (preview.profileDefaultsChanged > 0) {
      sub.push(`${preview.profileDefaultsChanged} 处兜底`);
    }
    if (preview.profileRulesChanged > 0) {
      sub.push(`${preview.profileRulesChanged} 条规则`);
    }
    parts.push(`${preview.profilesChanged} 个配置方案（${sub.join('、')}）`);
  }


  let dnsNote = '';
  if (preview.systemDNSPinnedToPrevious) {
    dnsNote = `；系统 DNS 已自动固定保持原节点「${preview.effectiveSystemDNSAfter}」`;
  } else if (preview.systemDNSAutoFollowDrift) {
    dnsNote = `；系统 DNS 为自动模式，将随默认代理从「${preview.effectiveSystemDNSBefore}」变为「${preview.effectiveSystemDNSAfter}」`;
  }


  if (parts.length === 0) {
    return `所有所选范围均已使用代理「${preview.targetKey}」${dnsNote}`;
  }
  return `已一键切换至代理「${preview.targetKey}」（已更新：${parts.join('、')}${dnsNote}）`;
}
