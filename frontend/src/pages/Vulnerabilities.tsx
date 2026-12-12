import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Finding, Scan } from "../api/types";
import { Card, Empty, ErrorBox, Loading, PageHeader, SeverityBadge, StatusBadge, Table } from "../components/ui";
import { fmtDate, SEV_LABEL, SEVERITIES } from "../lib/format";

export default function Vulnerabilities() {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("fail");
  const params = new URLSearchParams();
  params.set("status", status);
  if (severity) params.set("severity", severity);
  const q = useQuery({
    queryKey: ["findings", status, severity],
    queryFn: () => api.get<{ scan: Scan; findings: Finding[] }>(`/api/findings?${params}`),
  });

  if (q.isLoading) return <Loading />;
  if (q.error instanceof ApiError && q.error.status === 404) {
    return <><PageHeader title="Vulnérabilités" /><Card><Empty title="Aucun audit terminé" /></Card></>;
  }
  if (q.error) return <ErrorBox error={q.error} />;
  const { scan, findings } = q.data!;

  return (
    <>
      <PageHeader title="Vulnérabilités" subtitle={`Scan #${scan.id} — ${scan.domain} — ${fmtDate(scan.collected_at)}`} />
      <Card pad={false} actions={
        <>
          <select className="input !w-auto !py-1" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="fail">Vulnérables</option><option value="not_evaluated">Non évalués</option>
            <option value="error">En erreur</option><option value="pass">Conformes</option>
          </select>
          <select className="input !w-auto !py-1" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Toutes sévérités</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEV_LABEL[s]}</option>)}
          </select>
        </>
      } title={`${findings.length} résultat(s)`}>
        <Table head={["Sévérité", "ID", "Vulnérabilité", "Catégorie", "État", "Objets", "Détail"]} empty={!findings.length}>
          {findings.map((f) => (
            <tr key={f.id} className="hover:bg-ink-850">
              <td className="td"><SeverityBadge severity={f.severity} /></td>
              <td className="td mono text-ink-400">{f.check_id}</td>
              <td className="td"><Link to={`/vulnerabilities/${f.id}`} className="hover:text-sky-300">{f.title}</Link>
                {f.message && <p className="mt-0.5 text-xs text-ink-400">{f.message}</p>}</td>
              <td className="td text-ink-300">{f.category_label}</td>
              <td className="td"><StatusBadge status={f.status} /></td>
              <td className="td tabular-nums">{f.affected_count}</td>
              <td className="td"><Link to={`/vulnerabilities/${f.id}`} className="text-xs text-sky-300 hover:underline">Ouvrir</Link></td>
            </tr>
          ))}
        </Table>
      </Card>
    </>
  );
}
