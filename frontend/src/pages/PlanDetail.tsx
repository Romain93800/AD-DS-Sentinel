import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, Download, Play, RotateCcw, ShieldCheck, XCircle } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, download } from "../api/client";
import type { Action, Plan } from "../api/types";
import { Button, Card, CodeBlock, ErrorBox, Loading, Modal, Notice, PageHeader, SeverityBadge, StatusBadge, Tabs } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, display, fmtDate } from "../lib/format";

type Confirm = { kind: "execute" | "rollback"; action: Action } | null;

function ActionPanel({ id, mode, onChanged }: { id: number; mode: string; onChanged: () => void }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["action", id], queryFn: () => api.get<Action>(`/api/remediation/actions/${id}`) });
  const [tab, setTab] = useState<"script" | "explain" | "rollback" | "verify" | "result">("script");
  const [confirm, setConfirm] = useState<Confirm>(null);
  const [typed, setTyped] = useState("");
  const [comment, setComment] = useState("");

  const done = (a: Action) => { qc.setQueryData(["action", id], a); onChanged(); };
  const decide = useMutation({ mutationFn: (approve: boolean) => api.post<Action>(`/api/remediation/actions/${id}/decision`, { approve, comment: comment || null }), onSuccess: done });
  const execute = useMutation({ mutationFn: (c: string) => api.post<Action>(`/api/remediation/actions/${id}/execute`, { confirmation: c }), onSuccess: (a) => { done(a); setConfirm(null); setTab("result"); } });
  const rollback = useMutation({ mutationFn: (c: string) => api.post<Action>(`/api/remediation/actions/${id}/rollback`, { confirmation: c }), onSuccess: (a) => { done(a); setConfirm(null); setTab("result"); } });
  const verify = useMutation({ mutationFn: () => api.post<Action>(`/api/remediation/actions/${id}/verify`), onSuccess: (a) => { done(a); setTab("result"); } });

  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const a = q.data!;
  const admin = can(user?.role, "remediation.approve");
  const controlled = mode === "controlled";
  const expected = confirm ? `${confirm.kind === "execute" ? "ACTION" : "ROLLBACK"}-${a.id}` : "";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold">{a.title}</h3>
          <p className="mt-1 text-sm text-ink-400">Cible : <span className="text-ink-100">{a.target_name}</span>{a.target_dn && <span className="mono ml-2 break-all">{a.target_dn}</span>}</p>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-ink-400">
            <StatusBadge status={a.status} /> <span>Risque de l'opération :</span> <SeverityBadge severity={a.risk} />
            {!a.executable && <span className="rounded bg-amber-500/15 px-2 py-0.5 text-amber-200">Procédure manuelle (non exécutable)</span>}
          </div>
        </div>
        <div className="text-right text-xs text-ink-400">
          <p>Demandée par {a.requested_by}</p>
          {a.approved_by && <p>Décision : {a.approved_by} — {fmtDate(a.approved_at)}</p>}
          {a.executed_by && <p>Exécutée par {a.executed_by} — {fmtDate(a.executed_at)}</p>}
        </div>
      </div>

      {a.prerequisites && a.prerequisites.length > 0 && (
        <Notice tone="warn"><strong>Prérequis et validations manuelles :</strong>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">{a.prerequisites.map((p, i) => <li key={i}>{p}</li>)}</ul>
        </Notice>
      )}

      {a.changes && a.changes.length > 0 && (
        <div>
          <p className="label">Objets et attributs modifiés</p>
          <table className="w-full text-sm">
            <thead><tr><th className="th">Objet</th><th className="th">Attribut</th><th className="th">Avant</th><th className="th">Après</th></tr></thead>
            <tbody className="divide-y divide-ink-800">
              {a.changes.map((c, i) => (
                <tr key={i}><td className="td">{c.object}</td><td className="td mono">{c.attribute}</td>
                  <td className="td mono text-red-300">{display(c.before)}</td><td className="td mono text-emerald-300">{display(c.after)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Tabs value={tab} onChange={setTab} items={[
        { id: "script", label: "Script" }, { id: "explain", label: "Explication des commandes" },
        ...(a.rollback_script ? [{ id: "rollback" as const, label: "Rollback" }] : []),
        ...(a.verification_script ? [{ id: "verify" as const, label: "Vérification" }] : []),
        { id: "result", label: "Résultat & journal" },
      ]} />
      {tab === "script" && <CodeBlock code={a.script ?? ""} title={a.executable ? "Script de remédiation (PowerShell)" : "Procédure manuelle"} />}
      {tab === "explain" && (
        <ul className="space-y-3">
          {(a.explanation ?? []).map((e, i) => (
            <li key={i} className="rounded-lg border border-ink-700 bg-ink-850 p-3">
              <code className="mono block break-all text-sky-200">{e.command}</code>
              <p className="mt-1.5 text-sm text-ink-300">{e.explanation}</p>
            </li>
          ))}
          {!(a.explanation ?? []).length && <p className="text-sm text-ink-400">Aucune explication fournie.</p>}
        </ul>
      )}
      {tab === "rollback" && a.rollback_script && <CodeBlock code={a.rollback_script} title="Script de rollback" />}
      {tab === "verify" && a.verification_script && <CodeBlock code={a.verification_script} title="Script de vérification (lecture seule)" />}
      {tab === "result" && (
        <div className="space-y-3">
          {a.error && <ErrorBox error={a.error} />}
          {a.verification_result && <CodeBlock title="Résultat de la vérification" code={JSON.stringify(a.verification_result, null, 2)} maxHeight={240} />}
          {a.before_state && <CodeBlock title="État capturé (avant / après)" code={JSON.stringify(a.before_state, null, 2)} maxHeight={240} />}
          {a.output ? <CodeBlock title="Sortie d'exécution" code={a.output} maxHeight={300} /> : <p className="text-sm text-ink-400">Aucune exécution pour l'instant.</p>}
        </div>
      )}

      <div className="flex flex-wrap items-end gap-2 border-t border-ink-700 pt-4">
        {admin && a.status === "pending" && (
          <>
            <input className="input !w-72" placeholder="Commentaire (optionnel)" value={comment} maxLength={1000} onChange={(e) => setComment(e.target.value)} />
            <Button variant="success" onClick={() => decide.mutate(true)} loading={decide.isPending}><CheckCircle2 className="size-4" /> Approuver</Button>
            <Button variant="danger" onClick={() => decide.mutate(false)} loading={decide.isPending}><XCircle className="size-4" /> Rejeter</Button>
          </>
        )}
        {admin && a.executable && a.status === "approved" && (
          <Button variant="danger" disabled={!controlled} title={controlled ? undefined : "Exécution possible uniquement en mode « exécution contrôlée »"}
            onClick={() => { setTyped(""); setConfirm({ kind: "execute", action: a }); }}>
            <Play className="size-4" /> Exécuter…
          </Button>
        )}
        {admin && a.has_verification && ["succeeded", "partial", "verified", "verification_failed", "rollback_failed", "rolled_back"].includes(a.status) && (
          <Button onClick={() => verify.mutate()} loading={verify.isPending}><ShieldCheck className="size-4" /> Vérifier l'état</Button>
        )}
        {admin && a.has_rollback && ["succeeded", "partial", "verified", "verification_failed", "rollback_failed"].includes(a.status) && (
          <Button disabled={!controlled} onClick={() => { setTyped(""); setConfirm({ kind: "rollback", action: a }); }}><RotateCcw className="size-4" /> Rollback…</Button>
        )}
        {!admin && <p className="text-xs text-ink-400">Approbation et exécution réservées aux administrateurs.</p>}
      </div>
      <ErrorBox error={decide.error || verify.error} />

      <Modal open={!!confirm} title={confirm?.kind === "execute" ? "Confirmer l'exécution sur l'Active Directory" : "Confirmer le rollback"}
        onClose={() => setConfirm(null)}
        footer={<>
          <Button variant="ghost" onClick={() => setConfirm(null)}>Annuler</Button>
          <Button variant="danger" disabled={typed !== expected} loading={execute.isPending || rollback.isPending}
            onClick={() => (confirm?.kind === "execute" ? execute : rollback).mutate(typed)}>
            {confirm?.kind === "execute" ? "Exécuter maintenant" : "Lancer le rollback"}
          </Button>
        </>}>
        <p>Cette opération modifie l'annuaire de production : <strong>{a.title}</strong> sur <strong>{a.target_name}</strong>.</p>
        <p className="text-ink-300">Le script sera exécuté par le moteur PowerShell du serveur avec l'identité du service, journalisé dans le journal d'audit, puis suivi d'une vérification.</p>
        <label className="block">
          <span className="label">Saisissez <span className="mono text-ink-100">{expected}</span> pour confirmer</span>
          <input className="input mono" autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} />
        </label>
        <ErrorBox error={execute.error || rollback.error} />
      </Modal>
    </div>
  );
}

export default function PlanDetail() {
  const { id } = useParams();
  const { user } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["plan", id], queryFn: () => api.get<Plan>(`/api/remediation/plans/${id}`) });
  const mode = useQuery({ queryKey: ["mode"], queryFn: () => api.get<{ mode: string }>("/api/remediation/mode") });
  const [current, setCurrent] = useState<number | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const cancel = useMutation({ mutationFn: () => api.post<Plan>(`/api/remediation/plans/${id}/cancel`), onSuccess: (p) => qc.setQueryData(["plan", id], p) });

  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const p = q.data!;
  const actions = p.actions ?? [];
  const sel = current ?? actions[0]?.id ?? null;
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["plan", id] }); void qc.invalidateQueries({ queryKey: ["plans"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }); };

  return (
    <>
      <Link to="/remediation" className="mb-3 inline-flex items-center gap-1 text-xs text-ink-400 hover:text-ink-100"><ArrowLeft className="size-3.5" /> Centre de remédiation</Link>
      <PageHeader title={p.name} subtitle={<>Plan #{p.id} · scan #{p.scan_id} · créé par {p.created_by} le {fmtDate(p.created_at)} · <StatusBadge status={p.status} /></>}
        actions={<>
          {can(user?.role, "remediation.plan") && (
            <Button onClick={() => download(`/api/remediation/plans/${p.id}/script`, `adsentinel-plan-${p.id}.ps1`).catch(setErr)}>
              <Download className="size-4" /> Exporter le script
            </Button>
          )}
          {can(user?.role, "remediation.plan") && p.status !== "cancelled" && (
            <Button variant="ghost" onClick={() => cancel.mutate()} loading={cancel.isPending}>Annuler le plan</Button>
          )}
        </>} />
      <div className="mb-4 space-y-2"><ErrorBox error={err || cancel.error} /></div>
      {p.skipped.length > 0 && (
        <div className="mb-4">
          <Notice tone="warn"><strong>{p.skipped.length} objet(s) sans remédiation générée :</strong>
            <ul className="mt-1 list-disc pl-5 text-xs">{p.skipped.slice(0, 20).map((s, i) => <li key={i}>{s.check} — {s.object} : {s.reason}</li>)}</ul>
          </Notice>
        </div>
      )}
      <div className="grid gap-4 xl:grid-cols-[360px_minmax(0,1fr)]">
        <Card title={`Actions (${actions.length})`} pad={false}>
          <ul className="max-h-[70vh] divide-y divide-ink-800 overflow-y-auto">
            {actions.map((a) => (
              <li key={a.id}>
                <button onClick={() => setCurrent(a.id)} className={`w-full px-4 py-2.5 text-left hover:bg-ink-850 ${sel === a.id ? "bg-ink-850 ring-1 ring-inset ring-accent/40" : ""}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-xs text-ink-400">#{a.id} · {a.check_id}</span><StatusBadge status={a.status} />
                  </div>
                  <p className="mt-1 truncate text-sm">{a.title}</p>
                  <p className="truncate text-xs text-ink-400">{a.target_name}{!a.executable && " · manuel"}</p>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        <Card>{sel ? <ActionPanel key={sel} id={sel} mode={mode.data?.mode ?? "analysis"} onChanged={refresh} /> : <p className="text-sm text-ink-400">Aucune action.</p>}</Card>
      </div>
    </>
  );
}
