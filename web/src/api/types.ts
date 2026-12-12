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
  | "enriched"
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
  /** Runs SOAR response commands (`[response] enabled`). */
  response: boolean;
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

// ---------- Aegis rules ----------

export type RuleOrigin = { type: "sigma"; file: string } | { type: "builtin"; prefix: string };

export interface RuleNumbers {
  alerts_recent: number;
  recent_days: number;
  last_alert: string | null;
  /** Events this rule was part of that analysts closed (verdict window). */
  closed_events: number;
  false_positives: number;
  verdict_days: number;
}

export interface RuleRow {
  id: string;
  title: string;
  level: RuleLevel;
  kind: RuleKind;
  origin: RuleOrigin;
  techniques: string[];
  tactics: string[];
  description?: string;
  logsource: string;
  falsepositives?: string[];
  author?: string;
  status?: string;
  references?: string[];
  enabled: boolean;
  stats: RuleNumbers;
}

export interface RuleLoadError {
  file: string;
  message: string;
}

export interface RuleList {
  rules: RuleRow[];
  errors: RuleLoadError[];
  dir: string;
}

export interface RuleDetail extends RuleRow {
  yaml: string | null;
  alerts: AlertRow[];
}

export type LogSourceKind = "linux_auth_log" | "windows_event_log" | "suricata_eve";

export interface RuleTestRequest {
  rule_id?: string;
  yaml?: string;
  log_id?: string;
  source?: LogSourceKind;
  line?: string;
  hostname?: string;
}

export type MatchReason =
  | "matched"
  | "field_absent"
  | "value_mismatch"
  | "case_mismatch"
  | "existence"
  | "no_keyword_match"
  | "budget_exhausted";

export interface ItemTrace {
  field?: string;
  matcher: string;
  pattern?: string;
  actual?: unknown;
  matched: boolean;
  reason: MatchReason;
}

export type DetectionTrace =
  | { type: "all_of"; matched: boolean; items: ItemTrace[] }
  | { type: "any_of"; matched: boolean; branches: DetectionTrace[] }
  | { type: "and"; matched: boolean; branches: DetectionTrace[] }
  | { type: "keywords"; matched: boolean; item: ItemTrace }
  | { type: "conditional"; matched: boolean; condition: ConditionTrace }
  | { type: "array_match"; matched: boolean; field: string; quantifier: string; member_count: number; matched_count: number }
  | { type: "other"; matched: boolean; kind: string };

export type ConditionTrace =
  | { type: "selection"; name: string; matched: boolean; detection: DetectionTrace }
  | { type: "and"; matched: boolean; children: ConditionTrace[] }
  | { type: "or"; matched: boolean; children: ConditionTrace[] }
  | { type: "not"; matched: boolean; child: ConditionTrace }
  | {
      type: "quantified";
      quantifier: string;
      matched: boolean;
      need: number;
      got: number;
      branches: { name: string; matched: boolean; detection: DetectionTrace }[];
    };

export interface RuleExplanation {
  rule_title: string;
  rule_id?: string;
  matched: boolean;
  conditions: ConditionTrace[];
}

export interface RuleTestResult {
  id: string;
  title: string;
  level: RuleLevel;
  enabled: boolean;
  logsource_ok: boolean;
  matched: boolean;
  trace: RuleExplanation;
}

export interface RuleTestResponse {
  log: LogRecord;
  fields: Record<string, unknown>;
  source: { product: string; services: string[]; categories: string[] };
  tested: number;
  results: RuleTestResult[];
}

// ---------- SOAR ----------

export type ActionStatus = "proposed" | "declined" | "approved" | "sent" | "succeeded" | "failed" | "rejected" | "expired";

/** `ResponseAction` on the wire; only block/unblock are produced today. */
export interface ResponseActionJson {
  type: string;
  ip?: string;
  duration_secs?: number;
}

export interface ActionView {
  id: string;
  event_id?: number;
  alert_id?: string;
  playbook_id?: string;
  playbook_title?: string;
  agent_id: string;
  hostname: string;
  action: ResponseActionJson;
  target: string;
  status: ActionStatus;
  reason: string;
  proposed_at: string;
  decided_by: string | null;
  decided_at: string | null;
  sent_at: string | null;
  finished_at: string | null;
  detail: string | null;
  active_until: string | null;
  released_at: string | null;
  parent_id: string | null;
  /** Korean one-liner, e.g. "10.0.0.9 1시간 차단". */
  label: string;
  /** A block the host enforces right now. */
  in_force: boolean;
}

export interface ActionList {
  actions: ActionView[];
  pending: number;
  in_force: number;
}

export interface Playbook {
  id: string;
  title: string;
  description: string;
  enabled: boolean;
  rules: string[];
  min_level: RuleLevel | null;
  action: { type: "block_ip"; duration_secs: number };
  file: string;
}

export interface PlaybookList {
  dir: string;
  playbooks: Playbook[];
  errors: RuleLoadError[];
  /** Never blocked (VIGIL_SOAR_PROTECT). */
  protected: string[];
}

// ---------- 취약점 ----------

export interface HostVuln {
  agent_id: string;
  hostname: string;
  /** Source package, e.g. "openssh". */
  package: string;
  version: string;
  /** Version that fixes it; null = no fix shipped yet. */
  fixed_version: string | null;
  advisory_id: string;
  cve: string | null;
  summary: string;
  /** Distribution priority: negligible, low, medium, high, critical. */
  priority: string | null;
  cvss: number | null;
  /** Listed in CISA Known Exploited Vulnerabilities. */
  kev: boolean;
  ransomware: boolean;
  /** Probability of exploitation in 30 days (0..1). */
  epss: number | null;
  epss_percentile: number | null;
  published: string | null;
  first_seen: string;
}

export type VulnWhy = "cve" | "service";

export interface RelatedEvent {
  id: number;
  title: string;
  status: EventStatus;
  owner: string | null;
  risk_score: number;
  open: boolean;
  why: VulnWhy;
}

export interface VulnRow extends HostVuln {
  events: RelatedEvent[];
}

export interface HostInventory {
  agent_id: string;
  hostname: string;
  os_id: string;
  os_version: string;
  ecosystem: string | null;
  addresses: string[];
  package_count: number;
  collected_at: string;
  scanned_at: string | null;
  scan_error: string | null;
}

export interface VulnHost extends HostInventory {
  total: number;
  kev: number;
  critical: number;
  under_attack: number;
}

export interface VulnList {
  online: boolean;
  hosts: VulnHost[];
  vulns: VulnRow[];
}

export interface EventVulnItem extends HostVuln {
  why: VulnWhy | "kev" | "top";
}

export interface EventVulns {
  online: boolean;
  hosts: { hostname: string; agent_id: string; total: number; kev: number; scanned_at: string | null; scan_error: string | null }[];
  items: EventVulnItem[];
  alert_cves: string[];
}
