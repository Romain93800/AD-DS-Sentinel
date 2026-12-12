export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type CheckStatus = "fail" | "pass" | "not_evaluated" | "error" | "not_implemented";
export type Role = "viewer" | "auditor" | "operator" | "admin";

export interface User { id: number; username: string; role: Role; active: boolean; last_login: string | null }

export interface Counts { critical: number; high: number; medium: number; low: number; info: number }

export interface ScanSummary {
  score: number; risk_level: string; counts: Counts; failed_checks: number; passed_checks: number; not_evaluated: number;
  not_implemented: number; errors: number; affected_objects: number; coverage: number;
  categories: Record<string, { score: number; fail?: number; pass?: number; not_evaluated?: number; not_implemented?: number; error?: number }>;
  inventory: Record<string, number>;
}

export interface ModuleStatus { status: "ok" | "partial" | "failed" | "skipped"; duration_ms: number | null; error: string | null; warnings: string[]; count: number | null }

export interface Scan {
  id: number; created_at: string; finished_at: string | null; started_by: string; source: "live" | "import"; status: string;
  label: string | null; domain: string | null; forest: string | null; collected_at: string | null; score: number | null;
  risk_level: string | null; counts: Counts | null; affected_objects: number | null; coverage: number | null; error: string | null;
  sha256: string | null; summary?: ScanSummary; collection_status?: Record<string, ModuleStatus>; collector_version?: string; log?: string | null;
}

export interface Reference { title: string; url: string }

export interface CheckMeta {
  id: string; title: string; category: string; category_label: string; severity: Severity; description: string;
  technical_details: string; risk: string; business_risk: string; detection: string; recommendation: string;
  references: Reference[]; requires: string[]; collection_commands: string[]; prerequisites: string[];
  regression_risk: string; validation_procedure: string; implemented: boolean;
  result?: { status: CheckStatus; finding_id: number; affected_count: number; severity: Severity; message: string | null } | null;
}

export interface Finding {
  id: number; scan_id: number; check_id: string; status: CheckStatus; severity: Severity; category: string; category_label: string;
  title: string; affected_count: number; message: string | null;
}

export interface AffectedObject {
  id: number; finding_id: number; name: string; object_type: string; distinguished_name: string | null; domain: string | null;
  sid: string | null; attribute: string | null; current_value: string | null; recommended_value: string | null;
  details: Record<string, unknown>; check_id?: string; check_title?: string; severity?: Severity;
}

export interface FindingDetail extends Finding {
  check: CheckMeta | null; evidence: Record<string, unknown>; objects: AffectedObject[];
  actions: { id: number; plan_id: number; status: string; target_name: string; title: string }[];
}

export interface Action {
  id: number; plan_id: number; finding_id: number | null; check_id: string; title: string; target_name: string; target_dn: string | null;
  risk: Severity; executable: boolean; status: string; requested_by: string; approved_by: string | null; approved_at: string | null;
  executed_by: string | null; executed_at: string | null; error: string | null; has_rollback: boolean; has_verification: boolean;
  script?: string; rollback_script?: string | null; verification_script?: string | null;
  explanation?: { command: string; explanation: string }[]; prerequisites?: string[];
  changes?: { object: string; attribute: string; before: unknown; after: unknown }[]; output?: string | null;
  before_state?: Record<string, unknown> | null; verification_result?: Record<string, unknown> | null;
}

export interface Plan {
  id: number; name: string; scan_id: number; created_by: string; created_at: string; status: string; actions_count: number;
  status_counts: Record<string, number>; skipped: { object: string; check: string; reason: string }[]; actions?: Action[];
}

export interface Dashboard {
  scan: Scan | null; top_risks?: Finding[]; by_category?: ({ category: string; label: string } & Counts)[];
  history: { id: number; date: string; score: number; domain: string; counts: Counts }[];
  remediation: Record<string, number>; pending_actions?: number; open_findings?: number; done_actions?: number;
  powershell_available: boolean;
}

export interface Comparison {
  a: { id: number; created_at: string; score: number | null; risk_level: string | null }; b: { id: number; created_at: string; score: number | null; risk_level: string | null };
  score_delta: number; same_domain: boolean;
  new: CompareRow[]; resolved: CompareRow[]; persistent: CompareRow[]; regressions: CompareRow[];
}
export interface CompareRow {
  check_id: string; title: string; severity: Severity; category: string; before: string | null; after: string | null;
  before_count: number; after_count: number; objects_added?: number; objects_removed?: number;
}

export interface EngineStatus {
  available: boolean; executable: string | null; windows: boolean; version: string | null; ad_module: boolean | null;
  gp_module: boolean | null; domain_joined: boolean | null; dns_domain?: string; message?: string;
  diagnostics: { id: string; label: string; command: string }[];
}

export interface AuditEntry { id: number; ts: string; username: string; action: string; target: string | null; details: Record<string, unknown>; source_ip: string | null; hash: string }

export interface SettingsData {
  thresholds: Record<string, number | boolean>; remediation_mode: "analysis" | "assisted" | "controlled"; four_eyes: boolean;
  collector: { server: string; skip_host_checks: boolean; modules: string[] }; report_redaction: boolean; collector_modules?: string[];
}
