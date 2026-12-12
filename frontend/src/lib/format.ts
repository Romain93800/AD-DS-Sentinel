import type { Role, Severity } from "../api/types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export const SEV_LABEL: Record<string, string> = {
  critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible", info: "Info",
};

export const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8", info: "#94a3b8",
};

export const RISK_LABEL: Record<string, string> = {
  critical: "Risque critique", high: "Risque élevé", medium: "Risque modéré", low: "Risque faible",
};

export const STATUS_LABEL: Record<string, string> = {
  fail: "Vulnérable", pass: "Conforme", not_evaluated: "Non évalué", error: "Erreur", not_implemented: "Non implémenté",
  pending: "En attente", approved: "Approuvée", rejected: "Rejetée", running: "En cours", succeeded: "Appliquée",
  failed: "Échec", partial: "Partielle", verified: "Vérifiée", verification_failed: "Vérification KO",
  rolled_back: "Annulée (rollback)", rollback_failed: "Rollback KO", completed: "Terminé", cancelled: "Annulé",
  draft: "Brouillon", open: "Ouvert", ok: "OK", skipped: "Ignoré",
};

export const ROLE_LABEL: Record<Role, string> = {
  viewer: "Lecteur", auditor: "Auditeur", operator: "Opérateur", admin: "Administrateur",
};

const ROLE_ORDER: Role[] = ["viewer", "auditor", "operator", "admin"];
export const PERMS: Record<string, Role> = {
  "scan.run": "auditor", "report.export": "auditor", "diagnostic.run": "auditor", "remediation.plan": "operator",
  "remediation.approve": "admin", "remediation.execute": "admin", "settings.manage": "admin", "users.manage": "admin",
  "audit.read": "admin",
};
export function can(role: Role | undefined, perm: keyof typeof PERMS | string): boolean {
  if (!role) return false;
  const need = PERMS[perm] ?? "viewer";
  return ROLE_ORDER.indexOf(role) >= ROLE_ORDER.indexOf(need);
}

export function fmtDate(v: string | null | undefined, withTime = true): string {
  if (!v) return "—";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleString("fr-FR", withTime
    ? { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }
    : { day: "2-digit", month: "2-digit", year: "numeric" });
}

export function scoreColor(score: number | null | undefined): string {
  if (score == null) return "#7d8bab";
  if (score >= 80) return "#22c55e";
  if (score >= 60) return "#eab308";
  if (score >= 40) return "#f97316";
  return "#ef4444";
}

export function display(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}
