import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_SWITCH_PROXY_OPTIONS,
  applySwitchProxy,
  formatSwitchProxySummary,
  getProxyUsageSummary,
  previewSwitchProxy,
  resolveEffectiveSystemDNSProxy,
  resolveExistingProxyKey,
} from './proxySwitch.ts';


function makeSampleConfig() {
  return {
    schema_version: 2,
    redirect_port: 38990,
    bypass_private_ips: true,
    sniff_sni: true,
    sniff_timeout_ms: 250,
    log_level: 'info',
    system_dns_mode: 'split',
    system_dns_proxy: 'nano',
    proxies: {
      nano: { type: 'socks5', address: '127.0.0.1:65532' },
      jumengcloud: { type: 'socks5', address: '127.0.0.1:7892' },
      backup: { type: 'http', address: '127.0.0.1:8080' },
    },
    rules: [
      { name: 'BypassLocal', enabled: true, processes: ['nano.exe'], action: 'direct' },
      { name: 'BlockAds', enabled: true, processes: ['ads.exe'], action: 'block' },
      { name: 'Chrome', enabled: true, processes: ['chrome.exe'], action: 'proxy', proxy: 'nano' },
      { name: 'AlreadyTarget', enabled: true, processes: ['git.exe'], action: 'proxy', proxy: 'jumengcloud' },
    ],
    default_action: 'proxy',
    default_proxy: 'nano',
    active_profile: '严格白名单',
    profiles: [
      {
        name: '日常按需代理',
        default_action: 'direct',
        rules: [
          { name: 'BypassLocal', processes: ['nano.exe'], action: 'direct' },
          { name: 'Chrome', processes: ['chrome.exe'], action: 'proxy', proxy: 'nano' },
          { name: 'Git', processes: ['git.exe'], action: 'proxy', proxy: 'backup' },
        ],
      },
      {
        name: '严格白名单',
        default_action: 'proxy',
        default_proxy: 'nano',
        rules: [
          { name: 'BypassLocal', processes: ['nano.exe'], action: 'direct' },
          { name: 'Chrome', processes: ['chrome.exe'], action: 'proxy', proxy: 'nano' },
        ],
      },
    ],
  };
}


test('full switch updates default proxy, system DNS, active proxy rules, and all profiles', () => {
  const cfg = makeSampleConfig();
  const snapshotBefore = JSON.stringify(cfg);


  const { nextConfig, preview } = applySwitchProxy(cfg, 'jumengcloud', DEFAULT_SWITCH_PROXY_OPTIONS);


  // Original config must remain completely untouched (immutable).
  assert.equal(JSON.stringify(cfg), snapshotBefore);


  assert.equal(nextConfig.default_proxy, 'jumengcloud');
  assert.equal(nextConfig.system_dns_proxy, 'jumengcloud');
  assert.equal(nextConfig.rules[0].action, 'direct');
  assert.equal(nextConfig.rules[0].proxy, undefined);
  assert.equal(nextConfig.rules[1].action, 'block');
  assert.equal(nextConfig.rules[1].proxy, undefined);
  assert.equal(nextConfig.rules[2].proxy, 'jumengcloud');
  assert.equal(nextConfig.rules[3].proxy, 'jumengcloud');


  // Profile 0: direct default stays unset, proxy rules updated.
  assert.equal(nextConfig.profiles[0].default_action, 'direct');
  assert.equal(nextConfig.profiles[0].default_proxy, undefined);
  assert.equal(nextConfig.profiles[0].rules[0].action, 'direct');
  assert.equal(nextConfig.profiles[0].rules[1].proxy, 'jumengcloud');
  assert.equal(nextConfig.profiles[0].rules[2].proxy, 'jumengcloud');


  // Profile 1: proxy default and proxy rules updated.
  assert.equal(nextConfig.profiles[1].default_proxy, 'jumengcloud');
  assert.equal(nextConfig.profiles[1].rules[1].proxy, 'jumengcloud');


  assert.equal(preview.defaultProxyChanged, true);
  assert.equal(preview.previousDefaultProxy, 'nano');
  assert.equal(preview.systemDNSProxyChanged, true);
  assert.equal(preview.previousSystemDNSProxy, 'nano');
  assert.equal(preview.activeProxyRulesTotal, 2);
  assert.equal(preview.activeRulesChanged, 1);
  assert.equal(preview.profilesChanged, 2);
  assert.equal(preview.profileDefaultsChanged, 1);
  assert.equal(preview.profileRulesChanged, 3);
  assert.equal(preview.totalChanges, 7);


  // Preview helper matches apply result exactly.
  assert.deepEqual(previewSwitchProxy(cfg, 'jumengcloud'), preview);
});


test('switching again to the already-active target produces zero changes', () => {
  const cfg = makeSampleConfig();
  const { nextConfig } = applySwitchProxy(cfg, 'jumengcloud');
  const second = applySwitchProxy(nextConfig, 'jumengcloud');


  assert.equal(second.preview.totalChanges, 0);
  assert.equal(second.preview.defaultProxyChanged, false);
  assert.equal(second.preview.systemDNSProxyChanged, false);
  assert.equal(second.preview.activeRulesChanged, 0);
  assert.equal(second.preview.profilesChanged, 0);
  assert.match(formatSwitchProxySummary(second.preview), /均已使用代理「jumengcloud」/);
});


test('selective options skip unchecked targets while keeping active_profile in sync', () => {
  const cfg = makeSampleConfig();
  const { nextConfig, preview } = applySwitchProxy(cfg, 'jumengcloud', {
    includeDefaultProxy: true,
    includeActiveRules: false,
    includeSystemDNS: false,
    includeAllProfiles: false,
  });


  // Top-level default_proxy updated; active rules and system DNS untouched.
  assert.equal(nextConfig.default_proxy, 'jumengcloud');
  assert.equal(nextConfig.system_dns_proxy, 'nano');
  assert.equal(nextConfig.rules[2].proxy, 'nano');


  // Inactive profile untouched.
  assert.equal(nextConfig.profiles[0].rules[1].proxy, 'nano');
  assert.equal(nextConfig.profiles[0].rules[2].proxy, 'backup');


  // Active profile ('严格白名单') keeps its default_proxy synced, while its rules stay untouched.
  assert.equal(nextConfig.profiles[1].default_proxy, 'jumengcloud');
  assert.equal(nextConfig.profiles[1].rules[1].proxy, 'nano');


  assert.equal(preview.defaultProxyChanged, true);
  assert.equal(preview.systemDNSProxyChanged, false);
  assert.equal(preview.activeRulesChanged, 0);
  assert.equal(preview.profilesChanged, 1);
  assert.equal(preview.profileDefaultsChanged, 1);
  assert.equal(preview.profileRulesChanged, 0);
  assert.equal(preview.totalChanges, 2);
});


test('dormant default_proxy on direct-mode config is also updated to prevent stale references', () => {
  const cfg = makeSampleConfig();
  cfg.default_action = 'direct';
  cfg.default_proxy = 'nano';


  const { nextConfig, preview } = applySwitchProxy(cfg, 'jumengcloud');


  assert.equal(nextConfig.default_action, 'direct');
  assert.equal(nextConfig.default_proxy, 'jumengcloud');
  assert.equal(preview.defaultProxyApplicable, true);
  assert.equal(preview.defaultProxyChanged, true);
});


test('direct-mode config with empty default_proxy does not inject an unnecessary default_proxy', () => {
  const cfg = makeSampleConfig();
  cfg.default_action = 'direct';
  cfg.default_proxy = '';


  const { nextConfig, preview } = applySwitchProxy(cfg, 'jumengcloud');


  assert.equal(nextConfig.default_action, 'direct');
  assert.equal(nextConfig.default_proxy, '');
  assert.equal(preview.defaultProxyApplicable, false);
  assert.equal(preview.defaultProxyChanged, false);
});


test('throws clear error when target proxy does not exist', () => {
  const cfg = makeSampleConfig();
  assert.throws(() => applySwitchProxy(cfg, 'nonexistent'), /不存在/);
  assert.throws(() => previewSwitchProxy(cfg, '   '), /不存在/);
});


test('getProxyUsageSummary accurately counts all active and profile references', () => {
  const cfg = makeSampleConfig();
  const nanoUsage = getProxyUsageSummary(cfg, 'nano');
  assert.deepEqual(nanoUsage, {
    isDefaultProxy: true,
    isSystemDNSProxy: true,
    isSystemDNSAutoEffective: false,
    activeRuleCount: 1,
    profileCount: 2,
    profileDefaultCount: 1,
    profileRuleCount: 2,
    totalReferences: 6,
  });


  const backupUsage = getProxyUsageSummary(cfg, 'backup');
  assert.deepEqual(backupUsage, {
    isDefaultProxy: false,
    isSystemDNSProxy: false,
    isSystemDNSAutoEffective: false,
    activeRuleCount: 0,
    profileCount: 1,
    profileDefaultCount: 0,
    profileRuleCount: 1,
    totalReferences: 1,
  });
});


test('formatSwitchProxySummary lists all updated categories clearly', () => {
  const cfg = makeSampleConfig();
  const preview = previewSwitchProxy(cfg, 'jumengcloud');
  const msg = formatSwitchProxySummary(preview);


  assert.match(msg, /jumengcloud/);
  assert.match(msg, /默认兜底代理/);
  assert.match(msg, /系统 DNS 代理/);
  assert.match(msg, /1 条当前代理规则/);
  assert.match(msg, /2 个配置方案（1 处兜底、3 条规则）/);
});


test('config without profiles switches cleanly without creating profiles field', () => {
  const cfg = makeSampleConfig();
  delete cfg.profiles;
  delete cfg.active_profile;


  const { nextConfig, preview } = applySwitchProxy(cfg, 'jumengcloud');
  assert.equal(nextConfig.profiles, undefined);
  assert.equal(preview.profilesTotal, 0);
  assert.equal(preview.profilesChanged, 0);
  assert.equal(preview.totalChanges, 3);
});


test('audit #01: unchecking includeSystemDNS in auto mode pins previous effective node by default to prevent drift', () => {
  const cfg = {
    schema_version: 2,
    redirect_port: 38990,
    bypass_private_ips: true,
    sniff_sni: true,
    sniff_timeout_ms: 250,
    log_level: 'info',
    system_dns_mode: 'split',
    system_dns_proxy: '',
    proxies: {
      A: { type: 'socks5', address: '127.0.0.1:7890' },
      B: { type: 'socks5', address: '127.0.0.1:7891' },
    },
    rules: [],
    default_action: 'proxy',
    default_proxy: 'A',
  };


  const { nextConfig, preview } = applySwitchProxy(cfg, 'B', {
    includeDefaultProxy: true,
    includeActiveRules: false,
    includeSystemDNS: false,
    includeAllProfiles: false,
  });


  assert.equal(nextConfig.default_proxy, 'B');
  assert.equal(nextConfig.system_dns_proxy, 'A');
  assert.equal(resolveEffectiveSystemDNSProxy(nextConfig).key, 'A');
  assert.equal(resolveEffectiveSystemDNSProxy(nextConfig).source, 'explicit');


  assert.equal(preview.systemDNSIsAuto, true);
  assert.equal(preview.systemDNSMode, 'split');
  assert.equal(preview.effectiveSystemDNSBefore, 'A');
  assert.equal(preview.effectiveSystemDNSAfter, 'A');
  assert.equal(preview.systemDNSEffectiveChanged, false);
  assert.equal(preview.systemDNSPinnedToPrevious, true);
  assert.equal(preview.systemDNSAutoFollowDrift, false);
  assert.equal(preview.systemDNSProxyChanged, false);
  assert.equal(preview.totalChanges, 1);


  const summary = formatSwitchProxySummary(preview);
  assert.match(summary, /固定保持原节点「A」/);
});


test('audit #01: systemDNSAutoStrategy=follow_default keeps auto mode and reports effective DNS drift', () => {
  const cfg = {
    schema_version: 2,
    redirect_port: 38990,
    bypass_private_ips: true,
    sniff_sni: true,
    sniff_timeout_ms: 250,
    log_level: 'info',
    system_dns_mode: 'split',
    system_dns_proxy: '',
    proxies: {
      A: { type: 'socks5', address: '127.0.0.1:7890' },
      B: { type: 'socks5', address: '127.0.0.1:7891' },
    },
    rules: [],
    default_action: 'proxy',
    default_proxy: 'A',
  };


  const { nextConfig, preview } = applySwitchProxy(cfg, 'B', {
    includeDefaultProxy: true,
    includeActiveRules: false,
    includeSystemDNS: false,
    includeAllProfiles: false,
    systemDNSAutoStrategy: 'follow_default',
  });


  assert.equal(nextConfig.default_proxy, 'B');
  assert.equal(nextConfig.system_dns_proxy, '');
  assert.equal(resolveEffectiveSystemDNSProxy(nextConfig).key, 'B');
  assert.equal(resolveEffectiveSystemDNSProxy(nextConfig).source, 'default_proxy');


  assert.equal(preview.systemDNSIsAuto, true);
  assert.equal(preview.effectiveSystemDNSBefore, 'A');
  assert.equal(preview.effectiveSystemDNSAfter, 'B');
  assert.equal(preview.systemDNSEffectiveChanged, true);
  assert.equal(preview.systemDNSAutoFollowDrift, true);
  assert.equal(preview.systemDNSPinnedToPrevious, false);
  assert.equal(preview.totalChanges, 1);


  const summary = formatSwitchProxySummary(preview);
  assert.match(summary, /从「A」变为「B」/);
});


test('audit #05-9: proxy keys with leading/trailing spaces are preserved without crashing', () => {
  const spacedKey = ' spaced_proxy ';
  const cfg = {
    schema_version: 2,
    redirect_port: 38990,
    bypass_private_ips: true,
    sniff_sni: true,
    sniff_timeout_ms: 250,
    log_level: 'info',
    system_dns_mode: 'split',
    system_dns_proxy: '',
    proxies: {
      [spacedKey]: { type: 'socks5', address: '127.0.0.1:7890' },
      other: { type: 'http', address: '127.0.0.1:8080' },
    },
    rules: [],
    default_action: 'proxy',
    default_proxy: 'other',
  };


  assert.equal(resolveExistingProxyKey(cfg, spacedKey), spacedKey);


  const previewOnly = previewSwitchProxy(cfg, spacedKey);
  assert.equal(previewOnly.targetKey, spacedKey);


  const { nextConfig, preview } = applySwitchProxy(cfg, spacedKey);
  assert.equal(nextConfig.default_proxy, spacedKey);
  assert.equal(nextConfig.system_dns_proxy, spacedKey);
  assert.equal(preview.targetKey, spacedKey);
  assert.equal(resolveEffectiveSystemDNSProxy(nextConfig).key, spacedKey);


  // Non-existent whitespace-only key still throws.
  assert.throws(() => applySwitchProxy(cfg, '   '), /不存在/);
});


test('getProxyUsageSummary identifies auto-effective system DNS proxy when system_dns_mode is active', () => {
  const cfg = {
    schema_version: 2,
    redirect_port: 38990,
    bypass_private_ips: true,
    sniff_sni: true,
    sniff_timeout_ms: 250,
    log_level: 'info',
    system_dns_mode: 'split',
    system_dns_proxy: '',
    proxies: {
      A: { type: 'socks5', address: '127.0.0.1:7890' },
      B: { type: 'socks5', address: '127.0.0.1:7891' },
    },
    rules: [],
    default_action: 'proxy',
    default_proxy: 'A',
  };


  const usageA = getProxyUsageSummary(cfg, 'A');
  assert.equal(usageA.isSystemDNSProxy, true);
  assert.equal(usageA.isSystemDNSAutoEffective, true);
  assert.equal(usageA.totalReferences, 2);


  const usageB = getProxyUsageSummary(cfg, 'B');
  assert.equal(usageB.isSystemDNSProxy, false);
  assert.equal(usageB.isSystemDNSAutoEffective, false);


  // When system_dns_mode is off, auto fallback does not count as active system DNS usage.
  const offUsageA = getProxyUsageSummary({ ...cfg, system_dns_mode: 'off' }, 'A');
  assert.equal(offUsageA.isSystemDNSProxy, false);
  assert.equal(offUsageA.isSystemDNSAutoEffective, false);
});


test('resolveEffectiveSystemDNSProxy follows Go ResolveSystemDNSProxy priority and code-point sort', () => {
  // Code-point sort: 'B' (66) < 'a' (97), unlike localeCompare where 'a' < 'B'.
  const cfg = {
    schema_version: 2,
    redirect_port: 38990,
    bypass_private_ips: true,
    sniff_sni: true,
    sniff_timeout_ms: 250,
    log_level: 'info',
    system_dns_mode: 'split',
    system_dns_proxy: '',
    proxies: {
      a: { type: 'socks5', address: '127.0.0.1:7890' },
      B: { type: 'socks5', address: '127.0.0.1:7891' },
    },
    rules: [],
    default_action: 'direct',
    default_proxy: '',
  };


  assert.deepEqual(resolveEffectiveSystemDNSProxy(cfg), { key: 'B', source: 'first_proxy' });
  assert.deepEqual(resolveEffectiveSystemDNSProxy({ ...cfg, default_proxy: 'a' }), {
    key: 'a',
    source: 'default_proxy',
  });
  assert.deepEqual(
    resolveEffectiveSystemDNSProxy({ ...cfg, default_proxy: 'a', system_dns_proxy: 'B' }),
    { key: 'B', source: 'explicit' }
  );
  assert.deepEqual(resolveEffectiveSystemDNSProxy({ ...cfg, proxies: {} }), {
    key: '',
    source: 'none',
  });
});
