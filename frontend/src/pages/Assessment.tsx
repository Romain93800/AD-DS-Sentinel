import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { CheckMeta } from "../api/types";
import ScanLauncher from "../components/ScanLauncher";
import { Card, ErrorBox, Loading, PageHeader, SeverityBadge, StatusBadge, Table } from "../components/ui";

export default function Assessment() {
  const q = useQuery({ queryKey: ["checks"], queryFn: () => api.get<{ scan_id: number | null; checks: CheckMeta[] }>("/api/checks") });
  const [cat, setCat] = useState("");
  const [status, setStatus] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  const cats = useMemo(() => {
    const m = new Map<string, string>();
    q.data?.checks.forEach((c) => m.set(c.category, c.category_label));
    return [...m.entries()];
  }, [q.data]);

  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const { checks, scan_id } = q.data!;
  const rows = checks.filter((c) => (!cat || c.category === cat) &&
    (!status || (status === "not_implemented" ? !c.implemented : (c.result?.status ?? "none") === status)));
  const implemented = checks.filter((c) => c.implemented).length;

  return (
    <>
      <PageHeader title="Évaluation de sécurité"
        subtitle={`${checks.length} contrôles au catalogue, dont ${implemented} implémentés. ${scan_id ? `Résultats du scan #${scan_id}.` : "Aucun scan terminé."}`} />
      <Card title="Lancer un audit" className="mb-4"><ScanLauncher compact /></Card>
      <Card title="Catalogue des contrôles" pad={false}
        actions={
          <>
            <select className="input !w-auto !py-1" value={cat} onChange={(e) => setCat(e.target.value)}>
              <option value="">Toutes catégories</option>
              {cats.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
            <select className="input !w-auto !py-1" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">Tous résultats</option>
              <option value="fail">Vulnérable</option><option value="pass">Conforme</option>
              <option value="not_evaluated">Non évalué</option><option value="error">Erreur</option>
              <option value="not_implemented">Non implémenté</option>
            </select>
          </>
        }>
        <Table head={["", "ID", "Contrôle", "Catégorie", "Sévérité", "Résultat", "Objets"]} empty={!rows.length}>
          {rows.map((c) => (
            <Fragment key={c.id}>
              <tr className="cursor-pointer hover:bg-ink-850" onClick={() => setOpen(open === c.id ? null : c.id)}>
                <td className="td w-6 text-ink-400">{open === c.id ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}</td>
                <td className="td mono text-ink-400">{c.id}</td>
                <td className="td">{c.title}</td>
                <td className="td text-ink-300">{c.category_label}</td>
                <td className="td"><SeverityBadge severity={c.result?.severity ?? c.severity} /></td>
                <td className="td">
                  {!c.implemented ? <StatusBadge status="not_implemented" /> : c.result ? <StatusBadge status={c.result.status} /> : <span className="text-xs text-ink-400">—</span>}
                </td>
                <td className="td tabular-nums">
                  {c.result?.status === "fail" ? <Link className="text-sky-300 hover:underline" to={`/vulnerabilities/${c.result.finding_id}`} onClick={(e) => e.stopPropagation()}>{c.result.affected_count}</Link> : "—"}
                </td>
              </tr>
              {open === c.id && (
                <tr className="bg-ink-850/50">
                  <td />
                  <td colSpan={6} className="px-3 pb-4 pt-1 text-sm">
                    <div className="grid gap-4 lg:grid-cols-2">
                      <div className="space-y-2">
                        <p>{c.description}</p>
                        <p className="text-ink-300"><strong className="text-ink-100">Détection : </strong>{c.detection}</p>
                        {c.result?.message && <p className="text-amber-200/90"><strong>Résultat : </strong>{c.result.message}</p>}
                      </div>
                      <div className="space-y-2">
                        <p className="label">Données requises</p>
                        <p className="mono text-ink-300">{c.requires.join(", ") || "—"}</p>
                        <p className="label">Commandes de collecte</p>
                        <ul className="mono space-y-0.5 break-all text-ink-300">{c.collection_commands.map((x, i) => <li key={i}>{x}</li>)}</ul>
                      </div>
                    </div>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </Table>
      </Card>
    </>
  );
}
