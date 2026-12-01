import type {
  AppConfig,
  AppStatus,
  ConnRecord,
  LogEntry,
  ProxyConfig,
  ProxyTestResult,
  RunningProcess,
} from './types';

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data?.error || `HTTP ${resp.status}`);
  }
  return data as T;
}

export const api = {
  getStatus: () => request<AppStatus>('/api/status'),
  getConfig: () => request<AppConfig>('/api/config'),
  saveConfig: (cfg: AppConfig) =>
    request<AppConfig>('/api/config', { method: 'PUT', body: JSON.stringify(cfg) }),
  startEngine: () => request<AppStatus>('/api/engine/start', { method: 'POST' }),
  stopEngine: () => request<AppStatus>('/api/engine/stop', { method: 'POST' }),
  testProxy: (proxy: ProxyConfig, targetHost = 'www.google.com', targetPort = 443) =>
    request<ProxyTestResult>('/api/proxies/test', {
      method: 'POST',
      body: JSON.stringify({ proxy, target_host: targetHost, target_port: targetPort }),
    }),
  listProcesses: () => request<RunningProcess[]>('/api/processes'),
  getConnections: () => request<ConnRecord[]>('/api/connections'),
  clearClosedConnections: () =>
    request<{ ok: boolean }>('/api/connections/clear', { method: 'POST' }),
  getLogs: (afterId = 0) => request<LogEntry[]>(`/api/logs?after_id=${afterId}`),
  clearLogs: () => request<{ ok: boolean }>('/api/logs/clear', { method: 'POST' }),
  relaunchAdmin: () => request<{ ok: boolean }>('/api/relaunch-admin', { method: 'POST' }),
  emergencyCleanup: () =>
    request<{ ok: boolean; output: string; status: AppStatus }>('/api/emergency-cleanup', {
      method: 'POST',
    }),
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
  return val >= 100 || idx === 0 ? `${Math.round(val)} ${units[idx]}` : `${val.toFixed(1)} ${units[idx]}`;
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
