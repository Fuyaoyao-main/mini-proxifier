import type {
  AppConfig,
  AppStatus,
  ConnRecord,
  EmergencyCleanupResponse,
  LogEntry,
  ProxyConfig,
  ProxyNodeCheckResult,
  ProxyTestResult,
  RunningProcess,
} from './types';

declare global {
  interface Window {
    __mpIssueAuthNonce?: () => Promise<string>;
  }
}

export class ConfigConflictError extends Error {
  currentVersion: number;
  currentConfig?: AppConfig;

  constructor(message: string, currentVersion: number, currentConfig?: AppConfig) {
    super(message);
    this.name = 'ConfigConflictError';
    this.currentVersion = currentVersion;
    this.currentConfig = currentConfig;
  }
}

let csrfToken = '';
let authPromise: Promise<void> | null = null;

async function bootstrapSession(): Promise<void> {
  if (typeof window.__mpIssueAuthNonce !== 'function') {
    throw new Error('未检测到本地宿主鉴权通道，请在 Mini-Proxifier 桌面客户端窗口内使用');
  }
  const nonce = await window.__mpIssueAuthNonce();
  const resp = await fetch('/api/auth/session', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ nonce }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data?.csrf_token) {
    throw new Error(data?.error || `会话初始化失败 (HTTP ${resp.status})`);
  }
  csrfToken = data.csrf_token;
}

export async function ensureAuth(force = false): Promise<void> {
  if (!force && csrfToken) {
    return;
  }
  if (force) {
    csrfToken = '';
    authPromise = null;
  }
  if (!authPromise) {
    authPromise = bootstrapSession().catch((err) => {
      authPromise = null;
      throw err;
    });
  }
  return authPromise;
}

async function rawRequest(url: string, init?: RequestInit, retried = false): Promise<Response> {
  await ensureAuth();
  const method = (init?.method || 'GET').toUpperCase();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string>) || {}),
  };
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers['X-MP-CSRF'] = csrfToken;
  }
  const resp = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers,
  });
  if (resp.status === 401 && !retried) {
    await ensureAuth(true);
    return rawRequest(url, init, true);
  }
  return resp;
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await rawRequest(url, init);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data?.error || `HTTP ${resp.status}`);
  }
  return data as T;
}

export interface VersionedConfig {
  config: AppConfig;
  version: number;
}

export const api = {
  ensureAuth,
  getStatus: () => request<AppStatus>('/api/status'),
  getConfig: async (): Promise<VersionedConfig> => {
    const resp = await rawRequest('/api/config');
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data?.error || `HTTP ${resp.status}`);
    }
    const ver = Number(resp.headers.get('X-Config-Version') || '0');
    return { config: data as AppConfig, version: Number.isFinite(ver) ? ver : 0 };
  },
  saveConfig: async (cfg: AppConfig, expectedVersion?: number): Promise<VersionedConfig> => {
    const headers: Record<string, string> = {};
    if (expectedVersion && expectedVersion > 0) {
      headers['X-Config-Version'] = String(expectedVersion);
    }
    const resp = await rawRequest('/api/config', {
      method: 'PUT',
      headers,
      body: JSON.stringify(cfg),
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 409) {
      throw new ConfigConflictError(
        data?.error || '配置已被其他操作更新，请重试',
        Number(data?.current_version || resp.headers.get('X-Config-Version') || '0'),
        data?.config as AppConfig | undefined
      );
    }
    if (!resp.ok) {
      throw new Error(data?.error || `HTTP ${resp.status}`);
    }
    const ver = Number(resp.headers.get('X-Config-Version') || '0');
    return { config: data as AppConfig, version: Number.isFinite(ver) ? ver : 0 };
  },
  startEngine: () => request<AppStatus>('/api/engine/start', { method: 'POST' }),
  stopEngine: () => request<AppStatus>('/api/engine/stop', { method: 'POST' }),
  testProxy: (
    proxy: ProxyConfig,
    targetHost = 'www.google.com',
    targetPort = 443,
    proxyKey?: string
  ) =>
    request<ProxyTestResult>('/api/proxies/test', {
      method: 'POST',
      body: JSON.stringify({
        proxy_key: proxyKey,
        proxy,
        target_host: targetHost,
        target_port: targetPort,
      }),
    }),
  checkProxyNode: (proxy: ProxyConfig, proxyKey?: string) =>
    request<ProxyNodeCheckResult>('/api/proxies/check-node', {
      method: 'POST',
      body: JSON.stringify({
        proxy_key: proxyKey,
        proxy,
      }),
    }),
  listProcesses: () => request<RunningProcess[]>('/api/processes'),
  getConnections: () => request<ConnRecord[]>('/api/connections'),
  clearClosedConnections: () =>
    request<{ ok: boolean }>('/api/connections/clear', { method: 'POST' }),
  getLogs: (afterId = 0) => request<LogEntry[]>(`/api/logs?after_id=${afterId}`),
  clearLogs: () => request<{ ok: boolean }>('/api/logs/clear', { method: 'POST' }),
  clearDiskLogs: () =>
    request<{ ok: boolean; status?: AppStatus }>('/api/logs/clear-disk', { method: 'POST' }),
  relaunchAdmin: () =>
    request<{ ok: boolean; config_path?: string }>('/api/relaunch-admin', { method: 'POST' }),
  emergencyCleanup: async (): Promise<EmergencyCleanupResponse> => {
    const resp = await rawRequest('/api/emergency-cleanup', { method: 'POST' });
    const data = (await resp.json().catch(() => ({}))) as EmergencyCleanupResponse;
    if (!resp.ok || !data?.ok) {
      return {
        ok: false,
        error: data?.error || data?.output || `清理失败 (HTTP ${resp.status})`,
        output: data?.output || data?.error || `HTTP ${resp.status}`,
        cleanup: data?.cleanup,
        status: data?.status,
      };
    }
    return data;
  },
};

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return val >= 100 || idx === 0
    ? `${Math.round(val)} ${units[idx]}`
    : `${val.toFixed(1)} ${units[idx]}`;
}

export function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

export function formatDuration(ms: number): string {
  if (!ms || ms < 0) return '0ms';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const min = Math.floor(sec / 60);
  const rem = Math.floor(sec % 60);
  if (min < 60) return `${min}m ${rem}s`;
  const hr = Math.floor(min / 60);
  return `${hr}h ${min % 60}m`;
}
