export type UserRole = 'ADMIN' | 'SECURITY_ANALYST';

export interface User {
  id: number;
  name: string;
  email: string;
  role: UserRole;
  is_seeded_admin: boolean;
  created_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: User;
}

export type DetectionStatus = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS';
export type FileState = 'DELIVERED' | 'QUARANTINED' | 'PURGED' | 'BLOCKED';
export type DecisionStatus =
  | 'AUTO_DELIVERED'
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED_ALLOWED'
  | 'POSTPONED';
export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ThreatDecisionAction = 'APPROVE' | 'REJECT' | 'POSTPONE';

export interface StaticBreakdown {
  static_score: number;
  shannon_entropy: number;
  high_entropy_flag: boolean;
  entropy_note?: string;
  detected_magic: string;
  claimed_extension: string;
  magic_mismatch: boolean;
  code_indicators: string[];
  indicators: string[];
}

export interface DynamicBreakdown {
  dynamic_score: number;
  inferred_static_behaviors: {
    score: number;
    behaviors: string[];
    categories: string[];
    note?: string;
  };
  observed_transfer_metadata: {
    score: number;
    src_ip: string;
    transfers_last_60s_including_current?: number;
    burst_threshold_per_min?: number;
    burst_detected?: boolean;
    utc_hour?: number;
    off_hours_window_00_05_utc?: boolean;
    anomalies: string[];
    note?: string;
  };
  indicators: string[];
}

export interface InterceptedCase {
  id: number;
  case_id: string;
  idempotency_key: string | null;
  filename: string;
  file_size: number;
  content_type: string | null;
  sha256: string;
  src_ip: string;
  dest_ip: string;
  detection_trigger: string;
  detection_status: DetectionStatus;
  file_state: FileState;
  decision_status: DecisionStatus;
  static_score: number;
  dynamic_score: number;
  shannon_entropy: number;
  flagged_indicators: string[];
  static_breakdown: StaticBreakdown;
  dynamic_breakdown: DynamicBreakdown;
  threat_type: string | null;
  severity: SeverityLevel | null;
  confidence_score: number;
  mitre_attack_id: string | null;
  mitre_attack_name: string | null;
  threat_description: string | null;
  reasoning_summary: string | null;
  mitigation_measures: string[];
  ai_source: string;
  verified_by_user_id: number | null;
  verified_by_email: string | null;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface NarrationLog {
  id: number;
  case_id: string;
  stage: string;
  message: string;
  level: string;
  timestamp: string;
}

export interface BlockedIPRecord {
  id: number;
  ip_address: string;
  case_id: string | null;
  threat_reason: string;
  approved_by_user_id: number | null;
  approved_by_email: string;
  blocked_at: string;
  is_active: number;
  unblocked_at: string | null;
  unblocked_by_user_id: number | null;
  unblocked_by_email: string | null;
}

export interface LoginAuditRecord {
  id: number;
  user_id?: number | null;
  user_email: string;
  role: string;
  timestamp: string;
  ip_address: string;
  user_agent: string;
  status: 'SUCCESS' | 'FAILED';
}

export interface AdminStatsResponse {
  generated_at: string;
  requested_by: string;
  kpis: {
    total_files_inspected: number;
    total_threats_detected: number;
    blocked_today: number;
    active_blocked_ips: number;
    active_security_analysts: number;
  };
  traffic_series: Array<{ time: string; transfers: number; threats: number }>;
  severity_distribution: Array<{ name: SeverityLevel; value: number }>;
  mitigation_decisions: Array<{ decision: string; count: number }>;
  active_blocked_ips: BlockedIPRecord[];
  login_summary: { SUCCESS: number; FAILED: number };
  recent_audit_events: Array<{
    id: number;
    event_type: string;
    actor_email: string;
    actor_role: string;
    target_type: string | null;
    target_id: string | null;
    summary: string;
    timestamp: string;
  }>;
}

export interface FileExplorerStats {
  all: number;
  suspicious: number;
  safe: number;
  blocked_quarantined: number;
}

export interface ProxyStatusResponse {
  gateway_online: boolean;
  agent_active: boolean;
  ai_mode: string;
  groq_configured: boolean;
  pending_threats: number;
  total_inspected: number;
  last_agent_activity: {
    timestamp: string;
    stage: string;
    level: string;
  } | null;
  checked_at: string;
}
