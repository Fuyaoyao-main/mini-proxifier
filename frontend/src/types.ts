export type ActionType = 'proxy' | 'direct' | 'block';
export type SystemDNSMode = 'off' | 'split' | 'proxy_all';
export type DoHFailoverPolicy = 'off' | 'same_provider' | 'public';
export type UnresolvedOwnerPolicy = 'direct' | 'block';
export type PasswordAction = 'keep' | 'replace' | 'clear';


export interface ProxyConfig {
  type: 'socks5' | 'http';
  address: string;
  username?: string;
  password?: string;
  password_set?: boolean;
  password_action?: PasswordAction;
  password_source_key?: string;
}


export interface Rule {
  name: string;
  enabled?: boolean;
  processes: string[];
  ports?: number[];
  action: ActionType;
  proxy?: string;
}


export interface RuleProfile {
  name: string;
  description?: string;
  rules: Rule[];
  default_action: ActionType;
  default_proxy?: string;
  system_dns_mode?: SystemDNSMode;
}


export interface AppConfig {
  schema_version?: number;
  redirect_port: number;
  bypass_private_ips: boolean;
  sniff_sni: boolean;
  sniff_timeout_ms: number;
  log_level: string;
  persist_connection_logs?: boolean;
  diagnostic_until_ms?: number;
  close_to_tray?: boolean;
  disable_system_proxy?: boolean;
  restore_system_proxy_on_stop?: boolean;
  block_quic_for_proxy?: boolean;
  block_udp_for_proxy?: boolean;
  proxy_dns_for_proxy?: boolean;
  unresolved_owner_policy?: UnresolvedOwnerPolicy;
  strict_dual_stack?: boolean;
  dns_upstream?: string;
  doh_failover_policy?: DoHFailoverPolicy;
  system_dns_mode?: SystemDNSMode;
  system_dns_proxy?: string;
  system_dns_direct_domains?: string[];
  proxies: Record<string, ProxyConfig>;
  rules: Rule[];
  default_action: ActionType;
  default_proxy?: string;
  active_profile?: string;
  profiles?: RuleProfile[];
}


export interface TrafficPoint {
  ts: number;
  tx_rate: number;
  rx_rate: number;
  active: number;
}


export interface TelemetrySummary {
  active_conns: number;
  total_proxied: number;
  total_direct: number;
  total_blocked: number;
  total_errors: number;
  total_tx_bytes: number;
  total_rx_bytes: number;
  current_tx_bps: number;
  current_rx_bps: number;
  history: TrafficPoint[];
}


export interface AppStatus {
  version: string;
  pid: number;
  is_admin: boolean;
  engine_running: boolean;
  engine_error?: string;
  started_at?: number;
  config_path: string;
  log_path: string;
  disk_log_size_bytes?: number;
  windivert_ready: boolean;
  windivert_error?: string;
  active_redirect_port?: number;
  ipv6_supported?: boolean;
  ipv6_warning?: string;
  send_errors?: number;
  last_send_error?: string;
  unresolved_owner_count?: number;
  sys_proxy_enabled: boolean;
  sys_proxy_server?: string;
  sys_proxy_guard_active: boolean;
  sys_proxy_suppressed: number;
  sys_proxy_error?: string;
  sys_proxy_conflict?: string;
  config_version?: number;
  saved_config_version?: number;
  applied_config_version?: number;
  summary: TelemetrySummary;
}


export interface DriverUnloadResult {
  existed: boolean;
  stop_requested: boolean;
  stopped: boolean;
  delete_requested: boolean;
  deleted: boolean;
  marked_for_delete: boolean;
  current_state: number;
  message: string;
  error?: string;
}


export interface CleanupResult {
  ok: boolean;
  engine_stopped: boolean;
  engine_stop_error?: string;
  sys_proxy_restored: boolean;
  sys_proxy_conflict?: string;
  sys_proxy_error?: string;
  driver: DriverUnloadResult;
  message: string;
}


export interface EmergencyCleanupResponse {
  ok: boolean;
  error?: string;
  output: string;
  cleanup?: CleanupResult;
  status?: AppStatus;
}


export interface ConnRecord {
  id: number;
  pid: number;
  proc_name: string;
  proc_path?: string;
  target_host: string;
  target_ip: string;
  target_port: number;
  protocol: string;
  rule_name: string;
  action: ActionType;
  proxy_key?: string;
  proxy_addr?: string;
  status: 'active' | 'closed' | 'error' | 'blocked';
  error?: string;
  bytes_sent: number;
  bytes_recv: number;
  started_at: number;
  ended_at?: number;
  duration_ms: number;
}


export interface LogEntry {
  id: number;
  time: string;
  level: string;
  message: string;
}


export interface RunningProcess {
  name: string;
  path: string;
  count: number;
  pid: number;
}


export interface ProxyTestResult {
  ok: boolean;
  proxy_type: string;
  address: string;
  target: string;
  tcp_ms: number;
  total_ms: number;
  tcp_ok?: boolean;
  tunnel_ok?: boolean;
  tls_ok?: boolean;
  http_ok?: boolean;
  expected_status?: string;
  status_code?: number;
  status_text?: string;
  error?: string;
  checked_at_ms: number;
}


export type ProxyNodeStatus = 'ok' | 'abnormal' | 'warn' | 'error';


export interface ProxyNodeCheckResult {
  ok: boolean;
  node_status: ProxyNodeStatus;
  summary: string;
  proxy_type: string;
  address: string;
  exit_ip?: string;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  asn?: string;
  org?: string;
  isp?: string;
  timezone?: string;
  ip_source?: string;
  ip_error?: string;
  google_checked: boolean;
  google_status_code?: number;
  google_final_url?: string;
  google_redirect_chain?: string[];
  google_redirected_hk: boolean;
  google_region_hint?: string;
  google_latency_ms: number;
  google_error?: string;
  total_ms: number;
  checked_at_ms: number;
  error?: string;
}


export interface StreamFrame {
  status: AppStatus;
  connections: ConnRecord[];
  logs: LogEntry[];
}
