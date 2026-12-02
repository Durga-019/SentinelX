export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AlertStatus =
  | 'new'
  | 'investigating'
  | 'escalated'
  | 'resolved'
  | 'false_positive';

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'contained'
  | 'resolved'
  | 'closed';

export type ActionStatus = 'pending' | 'approved' | 'executed' | 'rejected';

export type LogFormat = 'syslog' | 'json' | 'csv' | 'windows';

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface User {
  id: string;
  email: string;
  full_name: string;
  username?: string;
  role: UserRole;
  is_active: boolean;
  department?: string;
  created_at: string;
  last_login?: string;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface RegisterRequest {
  email: string;
  password: string;
  full_name: string;
  username?: string;
  role?: UserRole;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user?: User;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  event_type: string;
  severity: Severity;
  source_ip: string;
  destination_ip?: string;
  source_port?: number;
  destination_port?: number;
  protocol?: string;
  hostname?: string;
  username?: string;
  process_name?: string;
  action?: string;
  outcome?: string;
  message: string;
  raw_data: Record<string, unknown> | string;
  log_format?: LogFormat | string;
  mitre_tactic?: string;
  mitre_technique?: string;
  risk_score?: number;
  tags?: string[];
  related_alerts?: Alert[];
  created_at?: string;
}

export interface AIExplanationData {
  alert_id?: string;
  what_happened: string;
  why_suspicious: string;
  evidence: string[];
  investigation_steps: string[];
  recommended_actions: string[];
  confidence_score?: number;
  mitre_tactic?: string;
  mitre_technique?: string;
  generated_at?: string;
}

export interface Alert {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  risk_score: number;
  event_id?: string;
  event?: SecurityEvent;
  source_ip?: string;
  destination_ip?: string;
  hostname?: string;
  rule_name?: string;
  mitre_tactic?: string;
  mitre_technique?: string;
  mitre_technique_id?: string;
  assigned_to?: string;
  incident_id?: string;
  ai_explanation?: AIExplanationData | null;
  tags?: string[];
  created_at: string;
  updated_at?: string;
}

export interface ResponseAction {
  id: string;
  incident_id: string;
  action_type: string;
  title: string;
  description: string;
  target?: string;
  status: ActionStatus;
  proposed_by?: string;
  approved_by?: string;
  executed_at?: string;
  created_at: string;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  assigned_to?: string;
  assigned_analyst?: string;
  linked_events?: SecurityEvent[];
  event_ids?: string[];
  alerts?: Alert[];
  actions?: ResponseAction[];
  affected_assets?: string[];
  tags?: string[];
  created_at: string;
  updated_at?: string;
  resolved_at?: string;
}

export interface DashboardStats {
  total_events: number;
  events_trend?: number;
  active_alerts: number;
  alerts_trend?: number;
  open_incidents: number;
  incidents_trend?: number;
  risk_score: number;
  risk_trend?: number;
  critical_alerts?: number;
  resolved_today?: number;
}

export interface AlertTrend {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface SeverityDistribution {
  severity: Severity;
  count: number;
  percentage?: number;
}

export interface TopSource {
  source_ip: string;
  event_count: number;
  alert_count?: number;
  country?: string;
  risk_score?: number;
}

export interface ThreatIntelGeolocation {
  country: string;
  country_code?: string;
  city?: string;
  region?: string;
  isp?: string;
  asn?: string;
  latitude?: number;
  longitude?: number;
}

export interface ThreatIntelResult {
  ip_address: string;
  reputation_score: number;
  is_malicious: boolean;
  risk_level: Severity;
  geolocation: ThreatIntelGeolocation;
  threat_categories: string[];
  tags?: string[];
  abuse_reports?: number;
  last_seen?: string;
  open_ports?: number[];
  summary?: string;
}

export interface LogUploadResult {
  upload_id?: string;
  filename: string;
  format: LogFormat;
  total_lines: number;
  parsed_count: number;
  events_created: number;
  alerts_triggered?: number;
  sample_events?: Partial<SecurityEvent>[];
  errors?: string[];
}

export interface UploadHistoryItem {
  id: string;
  filename: string;
  format: LogFormat;
  events_count: number;
  alerts_generated: number;
  status: 'completed' | 'processing' | 'failed';
  uploaded_by?: string;
  uploaded_at: string;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface NotificationPreferences {
  email_critical_alerts: boolean;
  email_incident_assigned: boolean;
  email_daily_digest: boolean;
  slack_webhook_enabled: boolean;
  slack_webhook_url?: string;
  min_severity_notify: Severity;
  auto_ai_triage: boolean;
}
