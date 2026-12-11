// Shapes returned by vigil-server under /api/v1. Field names follow the Rust
// structs (crates/vigil-server/src/view.rs, vigil-common).

export type EventStatus = "new" | "investigating" | "awaiting_approval" | "closed";
export type Resolution = "true_positive" | "false_positive" | "benign" | "duplicate";
export type RuleLevel = "informational" | "low" | "medium" | "high" | "critical";
export type RuleKind = "single" | "threshold" | "sequence" | "ai_schedule";
export type EntityKind = "host" | "ip" | "user" | "event";
export type EntityRole = "host" | "source" | "destination" | "actor";

export interface EntityRef {
  entity: { kind: EntityKind; value: string | number };
  role: EntityRole;
}

export interface RiskBreakdown {
  rule_severity: number;
  attack_stage: number;
  threat_intel: number;
  asset_criticality: number;
  vulnerability: number;
}

export interface EventView {
  id: number;
  title: string;
  status: EventStatus;
  resolution?: Resolution;
  risk: RiskBreakdown;
  owner?: string;
  alert_ids: string[];
  entities: EntityRef[];
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
  risk_score: number;
  risk_label: string;
  source_ips: string[];
  destination_ips: string[];
  user_names: string[];
  hosts: string[];
  alert_count: number;
}

export interface RuleRef {
  id: string;
  title: string;
  level: RuleLevel;
  kind: RuleKind;
  techniques?: string[];
}

export interface AlertRow {
  id: string;
  rule: RuleRef;
  detected_at: string;
  first_seen: string;
  last_seen: string;
  log_ids: string[];
  entities: EntityRef[];
  group_key: string;
  event_id: number;
}

export type ActivityKind =
  | "created"
  | "alert_added"
  | "status_changed"
  | "assigned"
  | "note"
  | "playbook_step"
  | "ai_analysis"
  | "closed";

export interface EventActivity {
  event_id: number;
  at: string;
  actor: string;
  kind: ActivityKind;
  message: string;
}

export interface EventDetail extends EventView {
  alerts: AlertRow[];
  activities: EventActivity[];
}

export interface SourceStats {
  hostname: string;
  dataset: string;
  agent_id: string;
  count: number;
  last_seen: string;
}

export interface Stats {
  total_logs: number;
  total_parsed: number;
  total_batches: number;
  total_alerts: number;
  total_events: number;
  open_events: number;
  logs_last_5m: number;
  sources: SourceStats[];
  version: string;
}

export interface HourCount {
  hour: string;
  count: number;
}

interface Endpoint {
  ip?: string;
  port?: number;
  domain?: string;
}

export interface LogRecord {
  id: string;
  "@timestamp": string;
  ingested_at: string;
  agent: { id: string; source: string };
  event: {
    kind?: string;
    category?: string[];
    action?: string;
    outcome?: "success" | "failure" | "unknown";
    code?: string;
    dataset: string;
    original?: string;
  };
  host: { name: string; ip?: string[]; os?: string };
  source?: Endpoint;
  destination?: Endpoint;
  user?: { name: string; domain?: string };
  process?: Record<string, unknown>;
  network?: { transport?: string; protocol?: string };
  file?: { path: string; sha256?: string };
  dns?: { question_name: string };
  url?: { full: string };
  labels?: Record<string, string>;
}

export interface LogQuery {
  limit?: number;
  q?: string;
  host?: string;
  dataset?: string;
  action?: string;
  source_ip?: string;
  user?: string;
  since?: string;
  until?: string;
}

export interface EventPatch {
  status?: EventStatus;
  owner?: string;
  resolution?: Resolution;
}

export type Verdict = "malicious" | "suspicious" | "benign";

export interface AnalysisResult {
  verdict?: Verdict | null;
  summary: string;
  techniques?: string[];
  next_steps?: string[];
  model: string;
  input_tokens: number;
  output_tokens: number;
}

export interface AiAnalysis {
  result: AnalysisResult;
  sent_context: string;
  /** [original, placeholder] pairs. Kept on the server, never sent to AI. */
  mappings: [string, string][];
  log_count: number;
}

export type AgentStatus = "online" | "offline" | "no_heartbeat";

export interface AgentRecord {
  agent_id: string;
  hostname: string;
  version: string;
  os: string;
  datasets: string[];
  spool_pending: number;
  started_at: string;
  first_seen: string;
  last_heartbeat: string;
}

/** GET /api/v1/agents. Liveness is from heartbeats, not from log traffic. */
export interface AgentView {
  agent_id: string;
  hostname: string;
  status: AgentStatus;
  /** Missing for agents that never sent a heartbeat. */
  agent?: AgentRecord;
  last_log?: string;
  stale_after_secs: number;
}

export type Role = "viewer" | "analyst" | "admin";

/** An account as the API returns it (never includes the password hash). */
export interface User {
  id: number;
  login: string;
  display_name: string;
  role: Role;
  active: boolean;
  created_at: string;
  password_changed_at: string;
  last_login_at?: string;
}

export interface Me {
  user: User;
  idle_timeout_secs: number;
}

export interface AuditRow {
  at: string;
  login: string;
  actor: string;
  kind: string;
  ip: string;
  detail: string;
}

export interface CreateUser {
  login: string;
  display_name?: string;
  role: Role;
  password: string;
}

export interface PatchUser {
  display_name?: string;
  role?: Role;
  active?: boolean;
  password?: string;
}
