import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Finding, Plan, Scan } from "../api/types";
import { Button, Card, Empty, ErrorBox, Field, Loading, Notice, PageHeader, SeverityBadge, StatusBadge, Table } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, fmtDate, STATUS_LABEL } from "../lib/format";

const MODES: Record<string, { title: string; text: string; tone: "ok" | "warn" | "danger" }> = {
  analysis: { title: "Mode analyse seule", tone: "ok", text: "Les plans et scripts peuvent être générés et exportés pour revue, mais aucune exécution n'est possible depuis AD Sentinel." },
  assisted: { title: "Mode remédiation assistée", tone: "warn", text: "Les actions peuvent être approuvées et les scripts exportés pour exécution manuelle par un administrateur. Aucune exécution depuis la plateforme." },
  controlled: { title: "Mode exécution contrôlée", tone: "danger", text: "Un administrateur peut exécuter une action approuvée, après confirmation explicite. Chaque exécution est journalisée et suivie d'une vérification." },
};

function NewPlan() {
  const qc = useQueryClient();
  const nav = useNavigate();
  const q = useQuery({ queryKey: ["findings", "fail", ""], queryFn: () => api.get<{ scan: Scan; findings: Finding[] }>("/api/findings?status=fail") });
  const [sel, setSel] = useState<Set<number>>(new Set());
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => api.post<Plan>("/api/remediation/plans", { scan_id: q.data!.scan.id, finding_ids: [...sel], name: name || `Plan du ${new Date().toLocaleDateString("fr-FR")}` }),
    onSuccess: (p) => { void qc.invalidateQueries({ queryKey: ["plans"] }); nav(`/remediation/plans/${p.id}`); },
  });
  if (q.isLoading) return <Loading />;
  if (q.error instanceof ApiError && q.error.status === 404) return <Empty title="Aucun audit terminé : rien à remédier." />;
  if (q.error) return <ErrorBox error={q.error} />;
  const fs = q.data!.findings;
  if (!fs.length) return <Empty title="Aucune vulnérabilité dans le dernier audit." />;
  const toggle = (id: number) => setSel((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-72 flex-1"><Field label="Nom du plan"><input className="input" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} placeholder="ex. Durcissement Kerberos" /></Field></div>
        <Button variant="primary" disabled={!sel.size} loading={create.isPending} onClick={() => create.mutate()}>
          <Plus className="size-4" /> Générer le plan ({sel.size} vulnérabilité(s))
        </Button>
      </div>
      <ErrorBox error={create.error} />
      <div className="max-h-80 overflow-y-auto rounded-lg border border-ink-700">
        <Table head={[<input key="a" type="checkbox" checked={sel.size === fs.length} onChange={() => setSel(sel.size === fs.length ? new Set() : new Set(fs.map((f) => f.id)))} />, "Sévérité", "ID", "Vulnérabilité", "Objets"]}>
          {fs.map((f) => (
            <tr key={f.id} className="hover:bg-ink-850">
              <td className="td"><input type="checkbox" checked={sel.has(f.id)} onChange={() => toggle(f.id)} /></td>
              <td className="td"><SeverityBadge severity={f.severity} /></td>
              <td className="td mono text-ink-400">{f.check_id}</td>
              <td className="td">{f.title}</td>
              <td className="td tabular-nums">{f.affected_count}</td>
            </tr>
          ))}
        </Table>
      </div>
      <p className="text-xs text-ink-400">La génération ne modifie rien dans l'annuaire : elle produit des scripts contextualisés, leur rollback et leur vérification, soumis à approbation.</p>
    </div>
  );
}

export default function Remediation() {
  const { user } = useAuth();
  const mode = useQuery({ queryKey: ["mode"], queryFn: () => api.get<{ mode: string; four_eyes: boolean }>("/api/remediation/mode") });
  const plans = useQuery({ queryKey: ["plans"], queryFn: () => api.get<Plan[]>("/api/remediation/plans") });
  const [showNew, setShowNew] = useState(false);
  const m = MODES[mode.data?.mode ?? "analysis"];

  return (
    <>
      <PageHeader title="Centre de remédiation" subtitle="Génération, revue, approbation, exécution contrôlée, vérification et rollback des correctifs."
        actions={can(user?.role, "remediation.plan") && <Button variant="primary" onClick={() => setShowNew((v) => !v)}><Plus className="size-4" /> Nouveau plan</Button>} />
      {m && (
        <div className="mb-4">
          <Notice tone={m.tone}>
            <strong>{m.title}.</strong> {m.text}
            {mode.data?.four_eyes && " La validation à quatre yeux est active : l'approbateur doit être différent du demandeur."}
            {can(user?.role, "settings.manage") && <> <Link to="/settings" className="underline">Modifier</Link></>}
          </Notice>
        </div>
      )}
      {showNew && <Card title="Nouveau plan de remédiation" className="mb-4"><NewPlan /></Card>}
      <Card title="Plans de remédiation" pad={false}>
        {plans.isLoading ? <Loading /> : plans.error ? <div className="p-4"><ErrorBox error={plans.error} /></div> : (
          <Table head={["#", "Nom", "Scan", "Créé par", "Date", "État", "Actions", "Répartition"]} empty={!plans.data!.length}>
            {plans.data!.map((p) => (
              <tr key={p.id} className="hover:bg-ink-850">
                <td className="td mono text-ink-400">{p.id}</td>
                <td className="td"><Link to={`/remediation/plans/${p.id}`} className="font-medium hover:text-sky-300">{p.name}</Link></td>
                <td className="td">#{p.scan_id}</td>
                <td className="td">{p.created_by}</td>
                <td className="td">{fmtDate(p.created_at)}</td>
                <td className="td"><StatusBadge status={p.status} /></td>
                <td className="td tabular-nums">{p.actions_count}</td>
                <td className="td text-xs text-ink-300">{Object.entries(p.status_counts).map(([k, v]) => `${STATUS_LABEL[k] ?? k} : ${v}`).join(" · ")}</td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
