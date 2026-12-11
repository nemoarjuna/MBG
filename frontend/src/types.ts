export interface HotspotInfo {
  active: boolean;
  interface_index?: number | null;
  interface_name: string;
  interface_description: string;
  gateway_ip: string;
  subnet_cidr: string;
  prefix_len: number;
  adapter_mac: string;
}

export interface EngineStatus {
  engine_running: boolean;
  engine_enabled: boolean;
  windivert_active: boolean;
  is_admin?: boolean;
  dry_run?: boolean;
  mac_mode?: string;
  last_error?: string;
}

export interface Device {
  mac: string;
  name: string;
  owner: string;
  notes: string;
  last_ip: string;
  hostname: string;
  status: "pending" | "approved" | "rejected" | "blocked";
  online: boolean;
  profile_id: string;
  dl_limit_kbps: number | null;
  ul_limit_kbps: number | null;
  total_dl_bytes: number;
  total_ul_bytes: number;
  first_seen: number;
  last_seen: number;
  dl_kbps?: number;
  ul_kbps?: number;
}

export interface BandwidthPreset {
  id: string;
  name: string;
  dl_limit_kbps: number | null;
  ul_limit_kbps: number | null;
  description: string;
}

export interface DomainRule {
  id: number;
  domain: string;
  category: string;
  scope: "global" | "device";
  target_mac: string;
  schedule_start: string | null;
  schedule_end: string | null;
  schedule_days: number[];
  enabled: boolean;
}

export interface BlockedLog {
  id: number;
  ts: number;
  mac: string;
  ip: string;
  device_name: string;
  domain: string;
  reason: string;
}

export interface AuditLog {
  id: number;
  ts: number;
  username: string;
  action: string;
  details: string;
  client_ip: string;
}

export interface UsageDay {
  bucket_date: string;
  dl_bytes: number;
  ul_bytes: number;
}

export interface SpeedPoint {
  ts: number;
  total_dl_kbps: number;
  total_ul_kbps: number;
  devices?: Record<string, { dl_kbps: number; ul_kbps: number }>;
}

export interface TelemetryPayload {
  type: string;
  timestamp: number;
  engine_connected: boolean;
  engine_status: EngineStatus;
  hotspot: HotspotInfo;
  snapshot: {
    total_dl_kbps: number;
    total_ul_kbps: number;
    series: SpeedPoint[];
    devices: Record<string, { dl_kbps: number; ul_kbps: number }>;
  };
  devices: Device[];
  pending_count: number;
}
