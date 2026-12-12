import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { GitCompare, Trash2 } from "lucide-react";
import { useState } from "react";
import { api } from "../api/client";
import type { Comparison, CompareRow, Scan } from "../api/types";
import { Button, Card, CodeBlock, ErrorBox, Loading, Modal, Notice, PageHeader, SeverityBadge, StatusBadge, Table } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, fmtDate, RISK_LABEL, scoreColor } from "../lib/format";

function Rows({ title, rows, tone }: { title: string; rows: CompareRow[]; tone: string }) {
  return (
    <Card title={<span className={tone}>{title} ({rows.length})</span>} pad={false}>
      <Table head={["Sévérité", "ID", "Contrôle", "Avant", "Après", "Objets"]} empty={!rows.length}>
        {rows.map((r) => (
          <tr key={r.check_id}>
            <td className="td"><SeverityBadge severity={r.severity} /></td>
            <td className="td mono text-ink-400">{r.check_id}</td>
            <td className="td">{r.title}</td>
            <td className="td">{r.before ? <StatusBadge status={r.before} /> : "—"}</td>
            <td className="td">{r.after ? <StatusBadge status={r.after} /> : "—"}</td>
            <td className="td text-xs tabular-nums">{r.before_count} → {r.after_count}
              {r.objects_added != null && <span className="ml-1 text-ink-400">(+{r.objects_added} / −{r.objects_removed})</span>}</td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

export default function History() {
  const { user } = useAuth();
  const qc = useQueryClient();
  const scans = useQuery({
    queryKey: ["scans"], queryFn: () => api.get<Scan[]>("/api/scans"),
    refetchInterval: (q) => (q.state.data?.some((s) => s.status === "running" || s.status === "pending") ? 4000 : false),
  });
  const [pick, setPick] = useState<number[]>([]);
  const [cmp, setCmp] = useState<[number, number] | null>(null);
  const [logScan, setLogScan] = useState<number | null>(null);
  const comparison = useQuery({ queryKey: ["compare", cmp], enabled: !!cmp, queryFn: () => api.get<Comparison>(`/api/scans/compare?a=${cmp![0]}&b=${cmp![1]}`) });
  const detail = useQuery({ queryKey: ["scan", logScan], enabled: logScan != null, queryFn: () => api.get<Scan>(`/api/scans/${logScan}`) });
  const del = useMutation({ mutationFn: (id: number) => api.del(`/api/scans/${id}`), onSuccess: () => { void qc.invalidateQueries({ queryKey: ["scans"] }); void qc.invalidateQueries({ queryKey: ["dashboard"] }); } });

  if (scans.isLoading) return <Loading />;
  if (scans.error) return <ErrorBox error={scans.error} />;
  const toggle = (id: number) => setPick((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p.slice(-1), id]));
  const c = comparison.data;

  return (
    <>
      <PageHeader title="Historique des scans" subtitle="Sélectionnez deux audits terminés pour les comparer."
        actions={<Button variant="primary" disabled={pick.length !== 2} onClick={() => setCmp([pick[0], pick[1]])}><GitCompare className="size-4" /> Comparer</Button>} />
      <Card pad={false}>
        <Table head={["", "#", "Date", "Source", "Domaine", "Libellé", "Par", "État", "Score", "Risque", ""]} empty={!scans.data!.length}>
          {scans.data!.map((s) => (
            <tr key={s.id} className="hover:bg-ink-850">
              <td className="td"><input type="checkbox" disabled={s.status !== "completed"} checked={pick.includes(s.id)} onChange={() => toggle(s.id)} /></td>
              <td className="td mono text-ink-400">{s.id}</td>
              <td className="td">{fmtDate(s.created_at)}</td>
              <td className="td">{s.source === "live" ? "Collecte live" : "Import"}</td>
              <td className="td">{s.domain ?? "—"}</td>
              <td className="td text-ink-300">{s.label ?? ""}</td>
              <td className="td">{s.started_by}</td>
              <td className="td"><StatusBadge status={s.status} />{s.error && <p className="mt-1 max-w-xs truncate text-xs text-red-300" title={s.error}>{s.error}</p>}</td>
              <td className="td font-semibold tabular-nums" style={{ color: scoreColor(s.score) }}>{s.score ?? "—"}</td>
              <td className="td text-xs">{s.risk_level ? RISK_LABEL[s.risk_level] : "—"}</td>
              <td className="td whitespace-nowrap">
                <button className="mr-2 text-xs text-sky-300 hover:underline" onClick={() => setLogScan(s.id)}>Journal</button>
                {can(user?.role, "settings.manage") && (
                  <button className="text-ink-400 hover:text-red-300" title="Supprimer" onClick={() => { if (confirm(`Supprimer le scan #${s.id} ?`)) del.mutate(s.id); }}>
                    <Trash2 className="inline size-3.5" />
                  </button>
                )}
              </td>
            </tr>
          ))}
        </Table>
      </Card>
      <div className="mt-3"><ErrorBox error={del.error} /></div>

      {cmp && (
        <div className="mt-6 space-y-4">
          {comparison.isLoading && <Loading />}
          <ErrorBox error={comparison.error} />
          {c && (
            <>
              <Card title={`Comparaison #${c.a.id} → #${c.b.id}`}>
                {!c.same_domain && <div className="mb-3"><Notice tone="warn">Attention : les deux audits portent sur des domaines différents.</Notice></div>}
                <div className="flex flex-wrap items-center gap-8 text-sm">
                  <div><p className="label">Avant ({fmtDate(c.a.created_at)})</p><p className="text-2xl font-semibold" style={{ color: scoreColor(c.a.score) }}>{c.a.score}</p></div>
                  <div><p className="label">Après ({fmtDate(c.b.created_at)})</p><p className="text-2xl font-semibold" style={{ color: scoreColor(c.b.score) }}>{c.b.score}</p></div>
                  <div><p className="label">Évolution</p><p className={`text-2xl font-semibold ${c.score_delta >= 0 ? "text-emerald-300" : "text-red-300"}`}>{c.score_delta > 0 ? "+" : ""}{c.score_delta}</p></div>
                  <div className="text-ink-300">{c.new.length} nouvelle(s) · {c.resolved.length} corrigée(s) · {c.regressions.length} régression(s) · {c.persistent.length} persistante(s)</div>
                </div>
              </Card>
              <div className="space-y-4">
                <Rows title="Régressions" rows={c.regressions} tone="text-red-300" />
                <Rows title="Nouvelles vulnérabilités" rows={c.new} tone="text-orange-300" />
                <Rows title="Vulnérabilités corrigées" rows={c.resolved} tone="text-emerald-300" />
                <Rows title="Vulnérabilités persistantes" rows={c.persistent} tone="text-ink-100" />
              </div>
            </>
          )}
        </div>
      )}

      <Modal open={logScan != null} title={`Scan #${logScan}`} onClose={() => setLogScan(null)} footer={<Button onClick={() => setLogScan(null)}>Fermer</Button>}>
        {detail.isLoading ? <Loading /> : detail.data && (
          <div className="space-y-2">
            <p className="text-xs text-ink-400">Empreinte SHA-256 du snapshot : <span className="mono break-all">{detail.data.sha256 ?? "—"}</span></p>
            {detail.data.collector_version && <p className="text-xs text-ink-400">Collecteur : {detail.data.collector_version}</p>}
            <CodeBlock title="Journal" code={detail.data.log || detail.data.error || "(aucun journal)"} maxHeight={320} />
          </div>
        )}
      </Modal>
    </>
  );
}
