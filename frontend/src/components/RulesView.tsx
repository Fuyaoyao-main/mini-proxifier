import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowRightLeft,
  ArrowUp,
  ArrowUpToLine,
  BookmarkPlus,
  Check,
  Cpu,
  Eye,
  GripVertical,
  Layers,
  Pencil,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import type { ActionType, AppConfig, Rule, RuleProfile, RunningProcess, SystemDNSMode } from '../types';
import { api } from '../api';
import { parseRulePortsStrict } from '../utils/ports';

interface Props {
  config: AppConfig;
  initialNewRuleProc?: string | null;
  onClearInitialProc: () => void;
  onSaveConfig: (cfg: AppConfig, toastMsg: string) => Promise<void>;
  onError: (msg: string) => void;
}

const SAFE_WINDOWS_SYSTEM_PROCS = [
  'System',
  'svchost.exe',
  'lsass.exe',
  'services.exe',
  'MsMpEng.exe',
  'MpDefenderCoreService.exe',
  'NisSrv.exe',
  'SecurityHealthService.exe',
  'MoUsoCoreWorker.exe',
  'TiWorker.exe',
  'TrustedInstaller.exe',
  'WaaSMedicAgent.exe',
  'WUDFHost.exe',
  'spoolsv.exe',
  'SearchIndexer.exe',
  'SearchHost.exe',
  'nvcontainer.exe',
  'NVDisplay.Container.exe',
  'ipfsvc.exe',
  'ipf_helper.exe',
];

function cloneRules(rules: Rule[]): Rule[] {
  return (rules || []).map((r) => ({
    ...r,
    processes: [...(r.processes || [])],
    ...(r.ports && r.ports.length > 0 ? { ports: [...r.ports] } : {}),
  }));
}

export const RulesView: React.FC<Props> = ({
  config,
  initialNewRuleProc,
  onClearInitialProc,
  onSaveConfig,
  onError,
}) => {
  // Currently viewed/edited profile tab (clicking a tab only switches the viewing page;
  // applying it to the live engine requires clicking the explicit "确定切换并启用" button).
  const [viewingProfileName, setViewingProfileName] = useState<string | null>(
    config.active_profile || (config.profiles && config.profiles.length > 0 ? config.profiles[0].name : null)
  );

  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [modalOpen, setModalOpen] = useState(false);

  // Draft form state
  const [name, setName] = useState('');
  const [processesText, setProcessesText] = useState('');
  const [portsText, setPortsText] = useState('');
  const [action, setAction] = useState<ActionType>('proxy');
  const [proxyKey, setProxyKey] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [insertPos, setInsertPos] = useState<number>(0);
  const [saving, setSaving] = useState(false);

  // Drag-and-drop state
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [dragOverIdx, setDragOverIdx] = useState<number | null>(null);

  // Process picker state
  const [pickerOpen, setPickerOpen] = useState(false);
  const [pickerTarget, setPickerTarget] = useState<'rule' | 'whitelist'>('rule');
  const [runningProcs, setRunningProcs] = useState<RunningProcess[]>([]);
  const [pickerLoading, setPickerLoading] = useState(false);
  const [pickerQuery, setPickerQuery] = useState('');
  const [pickedNames, setPickedNames] = useState<Set<string>>(new Set());

  // Save profile modal state
  const [profileModalOpen, setProfileModalOpen] = useState(false);
  const [profileName, setProfileName] = useState('');
  const [profileDesc, setProfileDesc] = useState('');
  const [profileBindDNS, setProfileBindDNS] = useState(true);

  // Whitelist mode generator modal state
  const [wlModalOpen, setWlModalOpen] = useState(false);
  const [wlProfileName, setWlProfileName] = useState('白名单模式（指定进程直连）');
  const [wlProxyKey, setWlProxyKey] = useState('');
  const [wlBypassProcs, setWlBypassProcs] = useState('');
  const [wlDirectProcs, setWlDirectProcs] = useState('');
  const [wlPreservedPortRules, setWlPreservedPortRules] = useState<Rule[]>([]);
  const [wlIncludeWinCore, setWlIncludeWinCore] = useState(true);
  const [wlSystemDNSMode, setWlSystemDNSMode] = useState<SystemDNSMode>('off');
  const [wlAutoBackup, setWlAutoBackup] = useState(true);

  const proxyKeys = useMemo(() => Object.keys(config.proxies || {}).sort(), [config.proxies]);
  const profiles = useMemo(() => config.profiles || [], [config.profiles]);

  // Keep viewingProfileName valid whenever profiles list changes
  useEffect(() => {
    if (profiles.length === 0) {
      if (viewingProfileName !== null) setViewingProfileName(null);
      return;
    }
    if (viewingProfileName && profiles.some((p) => p.name === viewingProfileName)) {
      return;
    }
    if (config.active_profile && profiles.some((p) => p.name === config.active_profile)) {
      setViewingProfileName(config.active_profile);
    } else {
      setViewingProfileName(profiles[0].name);
    }
  }, [profiles, config.active_profile, viewingProfileName]);

  const viewingProfile = useMemo(
    () => (viewingProfileName ? profiles.find((p) => p.name === viewingProfileName) || null : null),
    [profiles, viewingProfileName]
  );

  // If no profiles exist or we are viewing the currently active profile, edits apply live (and stay synced to the active profile).
  const isViewingActive = !viewingProfile || viewingProfile.name === config.active_profile;

  const displayedRules = isViewingActive ? config.rules || [] : viewingProfile.rules || [];
  const displayedDefaultAction = isViewingActive ? config.default_action : viewingProfile.default_action;
  const displayedDefaultProxy = isViewingActive
    ? config.default_proxy || ''
    : viewingProfile.default_proxy || '';
  const displayedSystemDNSMode: SystemDNSMode = isViewingActive
    ? config.system_dns_mode || 'off'
    : viewingProfile.system_dns_mode || config.system_dns_mode || 'off';

  const activeIsWhitelist = config.default_action === 'proxy';
  const displayedIsWhitelist = displayedDefaultAction === 'proxy';
  const activeProfileLabel =
    config.active_profile || (activeIsWhitelist ? '白名单模式' : '按需代理模式');

  useEffect(() => {
    if (initialNewRuleProc) {
      // Quick rule from ConnectionsView targets the currently active profile
      if (config.active_profile && profiles.some((p) => p.name === config.active_profile)) {
        setViewingProfileName(config.active_profile);
      }
      openCreateModal(initialNewRuleProc, (config.rules || []).length);
      onClearInitialProc();
    }
  }, [initialNewRuleProc]);

  const commitViewedChanges = async (
    patch: {
      rules?: Rule[];
      default_action?: ActionType;
      default_proxy?: string;
      system_dns_mode?: SystemDNSMode;
    },
    liveToast: string,
    draftToast: string
  ) => {
    if (isViewingActive) {
      const nextRules = patch.rules ? cloneRules(patch.rules) : cloneRules(config.rules);
      const nextDefAction = patch.default_action ?? config.default_action;
      const nextDefProxy =
        nextDefAction === 'proxy'
          ? patch.default_proxy !== undefined
            ? patch.default_proxy
            : config.default_proxy || proxyKeys[0] || ''
          : '';
      const nextSysDNS = patch.system_dns_mode ?? config.system_dns_mode;

      let nextProfiles = profiles;
      if (config.active_profile) {
        const idx = profiles.findIndex((p) => p.name === config.active_profile);
        if (idx >= 0) {
          nextProfiles = profiles.map((p, i) => {
            if (i !== idx) return p;
            const updated: RuleProfile = {
              ...p,
              rules: cloneRules(nextRules),
              default_action: nextDefAction,
              ...(nextDefAction === 'proxy' ? { default_proxy: nextDefProxy } : {}),
              ...(nextSysDNS ? { system_dns_mode: nextSysDNS } : {}),
            };
            if (nextDefAction !== 'proxy') {
              delete updated.default_proxy;
            }
            return updated;
          });
        }
      }

      await onSaveConfig(
        {
          ...config,
          rules: nextRules,
          default_action: nextDefAction,
          default_proxy: nextDefProxy,
          ...(nextSysDNS ? { system_dns_mode: nextSysDNS } : {}),
          profiles: nextProfiles,
        },
        liveToast
      );
      return;
    }

    if (!viewingProfile) return;
    const nextRules = patch.rules ? cloneRules(patch.rules) : cloneRules(viewingProfile.rules);
    const nextDefAction = patch.default_action ?? viewingProfile.default_action;
    const nextDefProxy =
      nextDefAction === 'proxy'
        ? patch.default_proxy !== undefined
          ? patch.default_proxy
          : viewingProfile.default_proxy || proxyKeys[0] || ''
        : '';
    const nextSysDNS = patch.system_dns_mode ?? viewingProfile.system_dns_mode;

    const nextProfiles = profiles.map((p) => {
      if (p.name !== viewingProfile.name) return p;
      const updated: RuleProfile = {
        ...p,
        rules: nextRules,
        default_action: nextDefAction,
        ...(nextDefAction === 'proxy' ? { default_proxy: nextDefProxy } : {}),
        ...(nextSysDNS ? { system_dns_mode: nextSysDNS } : {}),
      };
      if (nextDefAction !== 'proxy') {
        delete updated.default_proxy;
      }
      return updated;
    });

    await onSaveConfig(
      {
        ...config,
        profiles: nextProfiles,
      },
      draftToast
    );
  };

  const activateViewingProfile = async () => {
    if (!viewingProfile) return;
    setSaving(true);
    try {
      await onSaveConfig(
        {
          ...config,
          rules: cloneRules(viewingProfile.rules),
          default_action: viewingProfile.default_action,
          default_proxy:
            viewingProfile.default_action === 'proxy'
              ? viewingProfile.default_proxy || proxyKeys[0] || ''
              : '',
          ...(viewingProfile.system_dns_mode ? { system_dns_mode: viewingProfile.system_dns_mode } : {}),
          active_profile: viewingProfile.name,
        },
        `已切换并启用方案「${viewingProfile.name}」`
      );
    } finally {
      setSaving(false);
    }
  };

  const openCreateModal = (presetProc?: string, overrideLen?: number) => {
    setEditingIndex(null);
    setName(presetProc ? presetProc.replace(/\.exe$/i, '') : '');
    setProcessesText(presetProc || '');
    setPortsText('');
    // In whitelist mode (default=proxy), new rules are usually direct-allow entries; otherwise proxy.
    setAction(displayedIsWhitelist ? 'direct' : proxyKeys.length > 0 ? 'proxy' : 'direct');
    setProxyKey(displayedDefaultProxy || proxyKeys[0] || '');
    setEnabled(true);
    setInsertPos(overrideLen !== undefined ? overrideLen : displayedRules.length);
    setModalOpen(true);
  };

  const openEditModal = (idx: number) => {
    const r = displayedRules[idx];
    if (!r) return;
    setEditingIndex(idx);
    setName(r.name);
    setProcessesText((r.processes || []).join(', '));
    setPortsText((r.ports || []).join(', '));
    setAction(r.action);
    setProxyKey(r.proxy || proxyKeys[0] || '');
    setEnabled(r.enabled !== false);
    setInsertPos(idx);
    setModalOpen(true);
  };

  const openProcessPicker = async (target: 'rule' | 'whitelist' = 'rule') => {
    const sourceText = target === 'whitelist' ? wlDirectProcs : processesText;
    const current = new Set(
      sourceText
        .split(/[,，;；\n]/)
        .map((s) => s.trim())
        .filter(Boolean)
    );
    setPickerTarget(target);
    setPickedNames(current);
    setPickerQuery('');
    setPickerOpen(true);
    setPickerLoading(true);
    try {
      const list = await api.listProcesses();
      setRunningProcs(list);
    } catch {
      setRunningProcs([]);
    } finally {
      setPickerLoading(false);
    }
  };

  const applyPickedProcesses = () => {
    const joined = Array.from(pickedNames).join(', ');
    if (pickerTarget === 'whitelist') {
      setWlDirectProcs(joined);
    } else {
      setProcessesText(joined);
    }
    setPickerOpen(false);
  };

  const openSaveProfileModal = () => {
    setProfileName(
      viewingProfile?.name ||
        config.active_profile ||
        (displayedIsWhitelist ? '白名单模式（指定进程直连）' : '日常按需代理')
    );
    setProfileDesc(
      viewingProfile?.description ||
        (displayedIsWhitelist
          ? '默认走代理，仅白名单内的本地代理客户端与指定进程直连'
          : '默认直连，仅命中规则列表的程序走代理')
    );
    setProfileBindDNS(true);
    setProfileModalOpen(true);
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = profileName.trim();
    if (!trimmed) return;

    const snapshot: RuleProfile = {
      name: trimmed,
      description: profileDesc.trim() || undefined,
      rules: cloneRules(displayedRules),
      default_action: displayedDefaultAction,
      ...(displayedDefaultAction === 'proxy' ? { default_proxy: displayedDefaultProxy } : {}),
      ...(profileBindDNS ? { system_dns_mode: displayedSystemDNSMode } : {}),
    };

    const existingIdx = profiles.findIndex((p) => p.name === trimmed);
    const nextProfiles = [...profiles];
    if (existingIdx >= 0) {
      nextProfiles[existingIdx] = snapshot;
    } else {
      nextProfiles.push(snapshot);
    }

    const nextActiveProfile =
      isViewingActive && !config.active_profile ? trimmed : config.active_profile;

    setSaving(true);
    try {
      await onSaveConfig(
        {
          ...config,
          active_profile: nextActiveProfile,
          profiles: nextProfiles,
        },
        existingIdx >= 0 ? `已更新规则方案「${trimmed}」` : `已另存为新规则方案「${trimmed}」`
      );
      setViewingProfileName(trimmed);
      setProfileModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const deleteProfile = async (nameToDel: string, e: React.MouseEvent) => {
    e.stopPropagation();
    const nextProfiles = profiles.filter((p) => p.name !== nameToDel);
    const nextActive = config.active_profile === nameToDel ? '' : config.active_profile;
    await onSaveConfig(
      {
        ...config,
        profiles: nextProfiles,
        active_profile: nextActive,
      },
      `已删除规则方案「${nameToDel}」`
    );
    if (viewingProfileName === nameToDel) {
      setViewingProfileName(nextActive || nextProfiles[0]?.name || null);
    }
  };

  const openWhitelistWizard = () => {
    const bypassSet = new Set<string>(['clash-verge.exe', 'mihomo.exe', 'v2rayN.exe']);
    const directSet = new Set<string>();
    const portConstrained: Rule[] = [];
    for (const r of config.rules || []) {
      if (r.action !== 'direct' || r.enabled === false) continue;
      // Preserve port-restricted direct rules intact so the wizard never silently widens them to all ports.
      if (r.ports && r.ports.length > 0) {
        portConstrained.push({
          ...r,
          processes: [...(r.processes || [])],
          ports: [...r.ports],
        });
        continue;
      }
      if (/bypass|proxy|local/i.test(r.name)) {
        (r.processes || []).forEach((p) => bypassSet.add(p));
      } else {
        (r.processes || []).forEach((p) => directSet.add(p));
      }
    }
    if (directSet.size === 0 && portConstrained.length === 0) {
      directSet.add('msedge.exe');
      directSet.add('msedge_proxy.exe');
      directSet.add('msedge_pwa_launcher.exe');
    }
    setWlProfileName('白名单模式（指定进程直连）');
    setWlProxyKey(config.default_proxy || config.system_dns_proxy || proxyKeys[0] || '');
    setWlBypassProcs(Array.from(bypassSet).join(', '));
    setWlDirectProcs(Array.from(directSet).join(', '));
    setWlPreservedPortRules(portConstrained);
    setWlIncludeWinCore(true);
    setWlSystemDNSMode(config.system_dns_mode || 'off');
    setWlAutoBackup(!config.active_profile || !profiles.some((p) => p.name === config.active_profile));
    setWlModalOpen(true);
  };

  const submitWhitelistWizard = async (activateImmediately: boolean) => {
    if (!wlProxyKey) return;
    const parseList = (raw: string) =>
      Array.from(
        new Set(
          raw
            .split(/[,，;；\n]/)
            .map((s) => s.trim())
            .filter(Boolean)
        )
      );

    const bypassList = parseList(wlBypassProcs);
    const directList = parseList(wlDirectProcs);
    const newRules: Rule[] = [];
    if (bypassList.length > 0) {
      newRules.push({
        name: 'BypassLocalProxies',
        enabled: true,
        processes: bypassList,
        action: 'direct',
      });
    }
    if (wlIncludeWinCore) {
      newRules.push({
        name: 'WindowsCoreSystem',
        enabled: true,
        processes: [...SAFE_WINDOWS_SYSTEM_PROCS],
        action: 'direct',
      });
    }
    for (const pr of wlPreservedPortRules) {
      newRules.push({
        ...pr,
        processes: [...(pr.processes || [])],
        ports: pr.ports ? [...pr.ports] : undefined,
      });
    }
    if (directList.length > 0) {
      newRules.push({
        name: 'DirectProcessWhitelist',
        enabled: true,
        processes: directList,
        action: 'direct',
      });
    }

    const nextProfiles = [...profiles];
    if (wlAutoBackup && (config.rules || []).length > 0) {
      const backupName = config.active_profile || '日常按需代理';
      if (!nextProfiles.some((p) => p.name === backupName)) {
        nextProfiles.push({
          name: backupName,
          description: '自动备份：切换白名单模式前的规则快照',
          rules: cloneRules(config.rules || []),
          default_action: config.default_action,
          ...(config.default_action === 'proxy' ? { default_proxy: config.default_proxy } : {}),
          system_dns_mode: config.system_dns_mode || 'off',
        });
      }
    }

    const targetName = wlProfileName.trim() || '白名单模式（指定进程直连）';
    const wlProfile: RuleProfile = {
      name: targetName,
      description: '白名单模式：默认未命中规则的程序走代理，仅放行本地代理客户端与指定直连进程（不做目标地域判断）',
      rules: newRules,
      default_action: 'proxy',
      default_proxy: wlProxyKey,
      system_dns_mode: wlSystemDNSMode,
    };
    const existIdx = nextProfiles.findIndex((p) => p.name === targetName);
    if (existIdx >= 0) nextProfiles[existIdx] = wlProfile;
    else nextProfiles.push(wlProfile);

    setSaving(true);
    try {
      if (activateImmediately) {
        await onSaveConfig(
          {
            ...config,
            rules: cloneRules(newRules),
            default_action: 'proxy',
            default_proxy: wlProxyKey,
            system_dns_mode: wlSystemDNSMode,
            active_profile: targetName,
            profiles: nextProfiles,
          },
          `已保存并切换至白名单方案「${targetName}」`
        );
      } else {
        await onSaveConfig(
          {
            ...config,
            profiles: nextProfiles,
          },
          `已生成白名单方案「${targetName}」，可在页面中检查修改后再点击「确定切换并启用」`
        );
      }
      setViewingProfileName(targetName);
      setWlModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const procs = processesText
      .split(/[,，;；\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const parsedPorts = parseRulePortsStrict(portsText);
    if (parsedPorts.error) {
      onError(parsedPorts.error);
      return;
    }

    const newRule: Rule = {
      name: name.trim() || (procs[0] ? procs[0].replace(/\.exe$/i, '') : 'Rule'),
      enabled,
      processes: procs,
      ...(parsedPorts.ports && parsedPorts.ports.length > 0 ? { ports: parsedPorts.ports } : {}),
      action,
      ...(action === 'proxy' ? { proxy: proxyKey } : {}),
    };

    const nextRules = cloneRules(displayedRules);
    if (editingIndex === null) {
      const pos = Math.max(0, Math.min(insertPos, nextRules.length));
      nextRules.splice(pos, 0, newRule);
    } else {
      nextRules.splice(editingIndex, 1);
      const pos = Math.max(0, Math.min(insertPos, nextRules.length));
      nextRules.splice(pos, 0, newRule);
    }

    setSaving(true);
    try {
      await commitViewedChanges(
        { rules: nextRules },
        '分流规则已保存并实时生效',
        `已保存至方案「${viewingProfile?.name}」（尚未切换生效）`
      );
      setModalOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const toggleRuleEnabled = async (idx: number) => {
    const nextRules = displayedRules.map((r, i) =>
      i === idx ? { ...r, enabled: r.enabled === false ? true : false } : r
    );
    await commitViewedChanges(
      { rules: nextRules },
      '规则状态已热更新',
      `已更新方案「${viewingProfile?.name}」中的规则状态（尚未切换生效）`
    );
  };

  const reorderRule = async (fromIdx: number, toIdx: number, toastMsg = '规则优先级已更新') => {
    if (
      fromIdx === toIdx ||
      fromIdx < 0 ||
      toIdx < 0 ||
      fromIdx >= displayedRules.length ||
      toIdx >= displayedRules.length
    ) {
      return;
    }
    const nextRules = cloneRules(displayedRules);
    const [item] = nextRules.splice(fromIdx, 1);
    nextRules.splice(toIdx, 0, item);
    await commitViewedChanges(
      { rules: nextRules },
      toastMsg,
      `已调整方案「${viewingProfile?.name}」中的规则顺序（尚未切换生效）`
    );
  };

  const handleDragStart = (idx: number, e: React.DragEvent<HTMLTableRowElement>) => {
    setDragIdx(idx);
    setDragOverIdx(idx);
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', String(idx));
  };

  const handleDragOver = (idx: number, e: React.DragEvent<HTMLTableRowElement>) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    if (dragOverIdx !== idx) {
      setDragOverIdx(idx);
    }
  };

  const handleDrop = async (targetIdx: number, e: React.DragEvent<HTMLTableRowElement>) => {
    e.preventDefault();
    const from = dragIdx;
    setDragIdx(null);
    setDragOverIdx(null);
    if (from !== null && from !== targetIdx) {
      await reorderRule(from, targetIdx, `已将规则移至第 #${targetIdx + 1} 位并实时生效`);
    }
  };

  const handleDragEnd = () => {
    setDragIdx(null);
    setDragOverIdx(null);
  };

  const deleteRule = async (idx: number) => {
    const nextRules = displayedRules.filter((_, i) => i !== idx);
    await commitViewedChanges(
      { rules: nextRules },
      '规则已删除并生效',
      `已从方案「${viewingProfile?.name}」中删除规则（尚未切换生效）`
    );
  };

  const updateDefaultAction = async (nextAction: ActionType, nextProxy?: string) => {
    const chosenProxy =
      nextAction === 'proxy' ? nextProxy || displayedDefaultProxy || proxyKeys[0] || '' : '';
    await commitViewedChanges(
      {
        default_action: nextAction,
        default_proxy: chosenProxy,
      },
      '默认兜底策略已更新并生效',
      `已更新方案「${viewingProfile?.name}」的默认兜底策略（尚未切换生效）`
    );
  };

  const filteredProcs = useMemo(() => {
    const q = pickerQuery.trim().toLowerCase();
    if (!q) return runningProcs;
    return runningProcs.filter(
      (p) => p.name.toLowerCase().includes(q) || p.path.toLowerCase().includes(q)
    );
  }, [runningProcs, pickerQuery]);

  return (
    <div className="view-container">
      <div className="view-header">
        <h1 className="view-title">分流规则（自上而下优先匹配 · 支持拖拽排序）</h1>
        <div className="header-controls">
          <button
            type="button"
            className="btn"
            disabled={proxyKeys.length === 0}
            onClick={openWhitelistWizard}
            title="新建默认走代理 + 指定进程直连的白名单方案"
          >
            <ShieldCheck size={15} />
            新建白名单方案
          </button>
          <button type="button" className="btn" onClick={openSaveProfileModal}>
            <BookmarkPlus size={15} />
            另存为方案
          </button>
          <button type="button" className="btn btn-primary" onClick={() => openCreateModal()}>
            <Plus size={15} />
            新增规则
          </button>
        </div>
      </div>

      <div className="profile-bar">
        <div className="profile-chips">
          {profiles.length === 0 ? (
            <span style={{ fontSize: 'var(--text-compact)', color: 'var(--text-muted)' }}>
              尚未保存预设方案，点击右上角「另存为方案」或「新建白名单方案」快速建立多套规则
            </span>
          ) : (
            profiles.map((prof) => {
              const isActive = config.active_profile === prof.name;
              const isViewing = viewingProfile?.name === prof.name;
              const wl = prof.default_action === 'proxy';
              return (
                <button
                  key={prof.name}
                  type="button"
                  className={`profile-chip ${isViewing ? 'viewing' : ''} ${isActive ? 'is-active' : ''}`}
                  onClick={() => setViewingProfileName(prof.name)}
                  title={`点击查看并编辑「${prof.name}」的规则（${(prof.rules || []).length} 条）· 不会立即切换模式`}
                >
                  {isActive && <span className="profile-live-dot" title="当前引擎正在运行此方案" />}
                  <span>{prof.name}</span>
                  <span className="profile-chip-meta">
                    {wl ? '白名单' : '按需'} · {(prof.rules || []).length}
                  </span>
                  {isActive && <span className="profile-live-pill">生效中</span>}
                  <span
                    className="profile-chip-del"
                    title="删除此方案"
                    onClick={(e) => deleteProfile(prof.name, e)}
                  >
                    <X size={11} />
                  </span>
                </button>
              );
            })
          )}
        </div>

        {isViewingActive && (
          <span className={`profile-mode-badge ${activeIsWhitelist ? 'whitelist' : 'blacklist'}`}>
            <Layers size={13} />
            生效中 · {activeIsWhitelist ? '白名单模式（仅指定程序直连）' : '按需代理模式（默认直连）'}
          </span>
        )}
      </div>

      {!isViewingActive && viewingProfile && (
        <div className="profile-preview-banner">
          <div className="profile-preview-info">
            <div className="profile-preview-title">
              <Eye size={15} />
              <strong>正在预览 / 编辑「{viewingProfile.name}」（尚未切换生效）</strong>
              <span className={`profile-mode-badge ${displayedIsWhitelist ? 'whitelist' : 'blacklist'}`}>
                {displayedIsWhitelist
                  ? `白名单模式 · 默认走 ${displayedDefaultProxy || '代理'}`
                  : '按需代理模式 · 默认直连'}
              </span>
            </div>
            <div className="profile-preview-sub">
              当前引擎仍在运行「{activeProfileLabel}」。下方所有新增、编辑、删改与排序仅保存到此方案，修改确认无误后点击右侧按钮再切换生效。
            </div>
          </div>
          <div className="profile-preview-actions">
            {config.active_profile && profiles.some((p) => p.name === config.active_profile) && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setViewingProfileName(config.active_profile || null)}
              >
                返回生效中
              </button>
            )}
            <button
              type="button"
              className="btn btn-primary"
              disabled={saving}
              onClick={activateViewingProfile}
            >
              <ArrowRightLeft size={14} />
              {saving ? '切换中...' : '确定切换并启用'}
            </button>
          </div>
        </div>
      )}

      <div className="table-scroll">
        {displayedRules.length === 0 ? (
          <div className="empty-state">
            <strong>暂无自定义规则</strong>
            <span>点击右上角「新增规则」为指定进程配置固定代理通道或直连白名单。</span>
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 54 }}>启用</th>
                <th style={{ width: 140 }}>优先级（拖拽）</th>
                <th style={{ width: 170 }}>规则名称</th>
                <th>目标进程 / 路径匹配</th>
                <th style={{ width: 72 }}>端口</th>
                <th style={{ width: 132 }}>动作 / 代理通道</th>
                <th style={{ width: 82 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {displayedRules.map((r, idx) => {
                const isOn = r.enabled !== false;
                const isDragging = dragIdx === idx;
                const isDropBefore = dragIdx !== null && dragOverIdx === idx && dragIdx > idx;
                const isDropAfter = dragIdx !== null && dragOverIdx === idx && dragIdx < idx;
                const rowClasses = [
                  isOn ? '' : 'row-disabled',
                  isDragging ? 'row-dragging' : '',
                  isDropBefore ? 'row-drop-before' : '',
                  isDropAfter ? 'row-drop-after' : '',
                ]
                  .filter(Boolean)
                  .join(' ');

                return (
                  <tr
                    key={`${viewingProfile?.name || 'live'}-${r.name}-${idx}`}
                    className={rowClasses}
                    draggable
                    onDragStart={(e) => handleDragStart(idx, e)}
                    onDragOver={(e) => handleDragOver(idx, e)}
                    onDrop={(e) => handleDrop(idx, e)}
                    onDragEnd={handleDragEnd}
                  >
                    <td>
                      <label className="switch">
                        <input
                          type="checkbox"
                          checked={isOn}
                          onChange={() => toggleRuleEnabled(idx)}
                        />
                        <span className="switch-track" />
                      </label>
                    </td>
                    <td>
                      <div className="priority-cell">
                        <span className="drag-handle" title="按住上下拖拽调整匹配顺序">
                          <GripVertical size={14} />
                        </span>
                        <span className="priority-num mono">#{idx + 1}</span>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          disabled={idx === 0}
                          onClick={() => reorderRule(idx, 0, `已将「${r.name}」置顶至 #1`)}
                          title="置顶（最高优先级）"
                        >
                          <ArrowUpToLine size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          disabled={idx === 0}
                          onClick={() => reorderRule(idx, idx - 1)}
                          title="上移优先级"
                        >
                          <ArrowUp size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          disabled={idx === displayedRules.length - 1}
                          onClick={() => reorderRule(idx, idx + 1)}
                          title="下移优先级"
                        >
                          <ArrowDown size={13} />
                        </button>
                      </div>
                    </td>
                    <td>
                      <strong>{r.name}</strong>
                    </td>
                    <td className="mono" title={(r.processes || []).join(', ')}>
                      {r.processes && r.processes.length > 0 ? r.processes.join(', ') : '*（任意进程）'}
                    </td>
                    <td className="mono" style={{ color: 'var(--text-secondary)' }}>
                      {r.ports && r.ports.length > 0 ? r.ports.join(', ') : '全部'}
                    </td>
                    <td>
                      {r.action === 'proxy' && (
                        <span className="tag tag-proxy">代理 · {r.proxy}</span>
                      )}
                      {r.action === 'direct' && <span className="tag tag-direct">直连</span>}
                      {r.action === 'block' && <span className="tag tag-block">阻断</span>}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 4 }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          onClick={() => openEditModal(idx)}
                          title="编辑规则"
                        >
                          <Pencil size={14} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          onClick={() => deleteRule(idx)}
                          title="删除规则"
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

      <div className="default-rule-bar">
        <div>
          <strong>
            Default（默认兜底规则{!isViewingActive && viewingProfile ? ` · ${viewingProfile.name}` : ''}）
          </strong>
          <span style={{ marginLeft: 10, color: 'var(--text-muted)', fontSize: 'var(--text-compact)' }}>
            所有未命中以上规则的进程将按此策略处理
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <div className="segmented">
            {([
              ['direct', '直连'],
              ['proxy', '走代理'],
              ['block', '阻断'],
            ] as const).map(([val, label]) => (
              <button
                key={val}
                type="button"
                disabled={val === 'proxy' && proxyKeys.length === 0}
                className={displayedDefaultAction === val ? 'active' : ''}
                onClick={() => updateDefaultAction(val)}
              >
                {label}
              </button>
            ))}
          </div>
          {displayedDefaultAction === 'proxy' && (
            <select
              className="input"
              value={displayedDefaultProxy}
              onChange={(e) => updateDefaultAction('proxy', e.target.value)}
            >
              {proxyKeys.map((k) => (
                <option key={k} value={k}>
                  {k} ({config.proxies[k].address})
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>
                {editingIndex === null ? '新增分流规则' : '编辑分流规则'}
                {!isViewingActive && viewingProfile ? `（方案：${viewingProfile.name}）` : ''}
              </h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setModalOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleSaveRule}>
              <div className="modal-body">
                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">规则名称</label>
                    <input
                      className="input"
                      required
                      placeholder="例如：Chrome 或 开发工具"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">
                      {editingIndex === null ? '插入位置（匹配优先级）' : '规则位置（匹配优先级）'}
                    </label>
                    <select
                      className="input"
                      value={insertPos}
                      onChange={(e) => setInsertPos(Number(e.target.value))}
                    >
                      {editingIndex === null ? (
                        <>
                          <option value={0}>插入到最顶部（#1 最高优先级）</option>
                          {displayedRules.map((r, i) =>
                            i === 0 ? null : (
                              <option key={`${r.name}-${i}`} value={i}>
                                插入到「{r.name}」之前（#{i + 1}）
                              </option>
                            )
                          )}
                          {displayedRules.length > 0 && (
                            <option value={displayedRules.length}>
                              追加到末尾（#{displayedRules.length + 1}）
                            </option>
                          )}
                        </>
                      ) : (
                        displayedRules.map((_, i) => (
                          <option key={i} value={i}>
                            第 #{i + 1} 位{i === 0 ? '（最高优先级）' : i === displayedRules.length - 1 ? '（末尾）' : ''}
                          </option>
                        ))
                      )}
                    </select>
                  </div>
                </div>

                <div className="form-field">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <label className="form-label">匹配进程名或路径通配符（逗号分隔，留空表示任意）</label>
                    <button type="button" className="btn btn-sm" onClick={() => openProcessPicker('rule')}>
                      <Cpu size={13} />
                      从运行中进程选择
                    </button>
                  </div>
                  <input
                    className="input mono"
                    placeholder="例如：chrome.exe, Antigravity.exe, *d:\qq\*"
                    value={processesText}
                    onChange={(e) => setProcessesText(e.target.value)}
                  />
                </div>

                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">目标端口（可选，逗号分隔）</label>
                    <input
                      className="input mono"
                      placeholder="留空为全部端口，如 80, 443"
                      value={portsText}
                      onChange={(e) => setPortsText(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">执行动作</label>
                    <div className="segmented" style={{ width: 'fit-content' }}>
                      {([
                        ['proxy', '走代理'],
                        ['direct', '直连'],
                        ['block', '阻断'],
                      ] as const).map(([val, label]) => (
                        <button
                          key={val}
                          type="button"
                          disabled={val === 'proxy' && proxyKeys.length === 0}
                          className={action === val ? 'active' : ''}
                          onClick={() => setAction(val)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {action === 'proxy' && (
                  <div className="form-field">
                    <label className="form-label">选择代理通道</label>
                    <select
                      className="input"
                      value={proxyKey}
                      onChange={(e) => setProxyKey(e.target.value)}
                      required
                    >
                      {proxyKeys.map((k) => (
                        <option key={k} value={k}>
                          {k} ({config.proxies[k].type.toUpperCase()} {config.proxies[k].address})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>

              <div className="modal-footer">
                <button type="button" className="btn" onClick={() => setModalOpen(false)}>
                  取消
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving
                    ? '保存中...'
                    : isViewingActive
                    ? '保存并立即生效'
                    : '保存至该方案（暂不切换）'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {pickerOpen && (
        <div className="modal-backdrop" style={{ zIndex: 70 }} onClick={() => setPickerOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>选择正在运行的进程</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setPickerOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <div className="search-wrap" style={{ width: '100%' }}>
                <Search size={14} />
                <input
                  className="input"
                  style={{ width: '100%' }}
                  placeholder="搜索进程名或可执行文件路径..."
                  value={pickerQuery}
                  onChange={(e) => setPickerQuery(e.target.value)}
                  autoFocus
                />
              </div>

              <div className="proc-picker-list">
                {pickerLoading ? (
                  <div className="empty-state" style={{ padding: 24 }}>
                    正在扫描本机运行中的进程...
                  </div>
                ) : filteredProcs.length === 0 ? (
                  <div className="empty-state" style={{ padding: 24 }}>
                    未找到匹配的进程
                  </div>
                ) : (
                  filteredProcs.map((p) => {
                    const checked = pickedNames.has(p.name);
                    return (
                      <label key={p.name} className="proc-picker-item">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            const next = new Set(pickedNames);
                            if (checked) next.delete(p.name);
                            else next.add(p.name);
                            setPickedNames(next);
                          }}
                        />
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <strong className="mono">{p.name}</strong>
                            {p.count > 1 && (
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                {p.count} 个实例
                              </span>
                            )}
                          </div>
                          {p.path && <div className="proc-picker-path mono">{p.path}</div>}
                        </div>
                      </label>
                    );
                  })
                )}
              </div>
            </div>
            <div className="modal-footer">
              <span style={{ marginRight: 'auto', fontSize: 'var(--text-compact)', color: 'var(--text-muted)' }}>
                已选择 {pickedNames.size} 个进程
              </span>
              <button type="button" className="btn" onClick={() => setPickerOpen(false)}>
                取消
              </button>
              <button type="button" className="btn btn-primary" onClick={applyPickedProcesses}>
                确认填入
              </button>
            </div>
          </div>
        </div>
      )}

      {profileModalOpen && (
        <div className="modal-backdrop" onClick={() => setProfileModalOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>另存当前页面规则为方案</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setProfileModalOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleSaveProfile}>
              <div className="modal-body">
                <div className="form-field">
                  <label className="form-label">方案名称（同名方案将覆盖更新）</label>
                  <input
                    className="input"
                    required
                    placeholder="例如：日常按需代理 / 白名单模式（指定进程直连）"
                    value={profileName}
                    onChange={(e) => setProfileName(e.target.value)}
                    autoFocus
                  />
                </div>
                <div className="form-field">
                  <label className="form-label">备注说明（可选）</label>
                  <input
                    className="input"
                    placeholder="简要描述该套规则的适用场景"
                    value={profileDesc}
                    onChange={(e) => setProfileDesc(e.target.value)}
                  />
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 'var(--text-compact)', color: 'var(--text-secondary)' }}>
                  <input
                    type="checkbox"
                    checked={profileBindDNS}
                    onChange={(e) => setProfileBindDNS(e.target.checked)}
                  />
                  同时保存系统 DNS 接管模式（{displayedSystemDNSMode}），切换方案时联动恢复
                </label>
                <div style={{ fontSize: 'var(--text-compact)', color: 'var(--text-muted)', background: 'var(--bg-subtle)', padding: '8px 10px', borderRadius: 'var(--radius-sm)' }}>
                  将保存当前页面 <strong>{displayedRules.length}</strong> 条规则 + 默认兜底策略（
                  <strong>
                    {displayedDefaultAction === 'proxy'
                      ? `全局代理 via ${displayedDefaultProxy}`
                      : displayedDefaultAction === 'block'
                      ? '阻断'
                      : '直连'}
                  </strong>
                  ）至 config.json。
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn" onClick={() => setProfileModalOpen(false)}>
                  取消
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? '保存中...' : '保存方案'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {wlModalOpen && (
        <div className="modal-backdrop" onClick={() => setWlModalOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>新建白名单方案（指定进程直连）</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setWlModalOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                submitWhitelistWizard(false);
              }}
            >
              <div className="modal-body">
                <div className="form-row-2">
                  <div className="form-field">
                    <label className="form-label">方案名称</label>
                    <input
                      className="input"
                      required
                      value={wlProfileName}
                      onChange={(e) => setWlProfileName(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label className="form-label">默认全局代理通道</label>
                    <select
                      className="input"
                      required
                      value={wlProxyKey}
                      onChange={(e) => setWlProxyKey(e.target.value)}
                    >
                      {proxyKeys.map((k) => (
                        <option key={k} value={k}>
                          {k} ({config.proxies[k].address})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="form-field">
                  <label className="form-label">上游本地代理客户端防回环直连（必须保留）</label>
                  <input
                    className="input mono"
                    value={wlBypassProcs}
                    onChange={(e) => setWlBypassProcs(e.target.value)}
                    placeholder="nano.exe, Proxifier.exe"
                  />
                </div>

                <div className="form-field">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <label className="form-label">指定直连的白名单进程（按进程匹配，不做目标地域判断；其余未命中进程走代理）</label>
                    <button type="button" className="btn btn-sm" onClick={() => openProcessPicker('whitelist')}>
                      <Cpu size={13} />
                      从运行中进程选择
                    </button>
                  </div>
                  <input
                    className="input mono"
                    value={wlDirectProcs}
                    onChange={(e) => setWlDirectProcs(e.target.value)}
                    placeholder="msedge.exe, Weixin.exe, QQ.exe"
                  />
                  {wlPreservedPortRules.length > 0 && (
                    <div style={{ marginTop: 6, fontSize: 'var(--text-compact)', color: 'var(--text-muted)' }}>
                      已原样保留 {wlPreservedPortRules.length} 条带端口限制的直连规则（{wlPreservedPortRules.map((r) => `${r.name}:${(r.ports || []).join(',')}`).join('；')}），不会扩大为全部端口。
                    </div>
                  )}
                </div>

                <div className="form-field">
                  <label className="form-label">联动 Windows 共享 DNS（svchost.exe）模式</label>
                  <div className="segmented" style={{ width: 'fit-content' }}>
                    {(
                      [
                        ['off', '关闭（不影响其他应用 DNS）'],
                        ['split', '智能分流（豁免后缀走本地）'],
                        ['proxy_all', '全部代理（共享 DNS 均走远端）'],
                      ] as const
                    ).map(([val, label]) => (
                      <button
                        key={val}
                        type="button"
                        className={wlSystemDNSMode === val ? 'active' : ''}
                        onClick={() => setWlSystemDNSMode(val)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 'var(--text-compact)', color: 'var(--text-secondary)' }}>
                  <input
                    type="checkbox"
                    checked={wlIncludeWinCore}
                    onChange={(e) => setWlIncludeWinCore(e.target.checked)}
                  />
                  自动放行安全的 Windows 系统核心服务（System 内核 / Update / Defender / 驱动 / svchost 非 53 端口，不含 WebView2 与脚本解释器）
                </label>

                <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 'var(--text-compact)', color: 'var(--text-secondary)' }}>
                  <input
                    type="checkbox"
                    checked={wlAutoBackup}
                    onChange={(e) => setWlAutoBackup(e.target.checked)}
                  />
                  自动将当前规则备份为「日常按需代理」方案（随时可一键切回）
                </label>
              </div>
              <div className="modal-footer">
                <button type="button" className="btn" onClick={() => setWlModalOpen(false)}>
                  取消
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={saving || !wlProxyKey}
                  onClick={() => submitWhitelistWizard(true)}
                >
                  <Check size={14} />
                  保存并立即启用
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving || !wlProxyKey}>
                  <Eye size={14} />
                  {saving ? '保存中...' : '保存并先预览编辑'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
