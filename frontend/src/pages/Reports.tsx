import { useQuery } from "@tanstack/react-query";
import { FileCode, FileJson, FileSpreadsheet, FileText, Presentation } from "lucide-react";
import { useState } from "react";
import { api, download } from "../api/client";
import type { Scan, SettingsData } from "../api/types";
import { Button, Card, Empty, ErrorBox, Loading, Notice, PageHeader } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, fmtDate } from "../lib/format";

const KINDS = [
  { id: "executive", label: "Rapport exécutif", desc: "Synthèse pour la direction : score, niveau de risque, principaux risques et tendance.", icon: Presentation, ext: "html" },
  { id: "technical", label: "Rapport technique", desc: "Détail de chaque vulnérabilité : preuves, objets concernés, recommandations, références.", icon: FileText, ext: "html" },
  { id: "csv", label: "Export CSV", desc: "Une ligne par objet affecté (protégé contre l'injection de formules).", icon: FileSpreadsheet, ext: "csv" },
  { id: "json", label: "Export JSON", desc: "Modèle complet, exploitable par un SIEM ou un outil tiers.", icon: FileJson, ext: "json" },
] as const;

export default function Reports() {
  const { user } = useAuth();
  const scans = useQuery({ queryKey: ["scans"], queryFn: () => api.get<Scan[]>("/api/scans") });
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => api.get<SettingsData>("/api/settings") });
  const [scanId, setScanId] = useState<number | null>(null);
  const [redact, setRedact] = useState<boolean | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState<string | null>(null);

  if (scans.isLoading) return <Loading />;
  if (scans.error) return <ErrorBox error={scans.error} />;
  const done = scans.data!.filter((s) => s.status === "completed");
  if (!done.length) return <><PageHeader title="Rapports" /><Card><Empty title="Aucun audit terminé à exporter" /></Card></>;
  const sid = scanId ?? done[0].id;
  const red = redact ?? settings.data?.report_redaction ?? false;
  const allowed = can(user?.role, "report.export");

  async function get(kind: string, ext: string) {
    setErr(null);
    setBusy(kind);
    try { await download(`/api/reports/${sid}/${kind}?redact=${red}`, `adsentinel-scan${sid}-${kind}.${ext}`); }
    catch (e) { setErr(e); }
    finally { setBusy(null); }
  }

  return (
    <>
      <PageHeader title="Rapports" subtitle="Les exports sont générés à partir des résultats enregistrés et tracés dans le journal d'audit." />
      <Card className="mb-4">
        <div className="flex flex-wrap items-end gap-4">
          <label className="block min-w-80">
            <span className="label">Audit</span>
            <select className="input" value={sid} onChange={(e) => setScanId(Number(e.target.value))}>
              {done.map((s) => <option key={s.id} value={s.id}>#{s.id} — {s.domain} — {fmtDate(s.collected_at)} — score {s.score}</option>)}
            </select>
          </label>
          <label className="flex items-center gap-2 pb-2 text-sm">
            <input type="checkbox" checked={red} onChange={(e) => setRedact(e.target.checked)} />
            Masquer les données sensibles (DN, SID)
          </label>
        </div>
      </Card>
      {!allowed && <div className="mb-4"><Notice tone="warn">L'export de rapports nécessite le rôle Auditeur.</Notice></div>}
      <ErrorBox error={err} />
      <div className="mt-4 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {KINDS.map((k) => (
          <div key={k.id} className="card flex flex-col p-5">
            <k.icon className="size-6 text-sky-300" />
            <p className="mt-3 font-semibold">{k.label}</p>
            <p className="mt-1 flex-1 text-sm text-ink-400">{k.desc}</p>
            <Button className="mt-4" variant="primary" disabled={!allowed} loading={busy === k.id} onClick={() => get(k.id, k.ext)}>Télécharger</Button>
          </div>
        ))}
      </div>
      <p className="mt-4 flex items-center gap-1.5 text-xs text-ink-400"><FileCode className="size-3.5" /> PDF : ouvrez un rapport HTML et utilisez « Imprimer → Enregistrer en PDF » (mise en page d'impression incluse). La génération PDF native est prévue.</p>
    </>
  );
}
