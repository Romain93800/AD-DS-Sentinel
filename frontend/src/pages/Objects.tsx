import { useQuery } from "@tanstack/react-query";
import { useDeferredValue, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { AffectedObject } from "../api/types";
import { Card, Empty, ErrorBox, Loading, PageHeader, SeverityBadge, Table } from "../components/ui";
import { display, SEV_LABEL, SEVERITIES } from "../lib/format";

export default function Objects() {
  const [search, setSearch] = useState("");
  const [type, setType] = useState("");
  const [severity, setSeverity] = useState("");
  const s = useDeferredValue(search);
  const params = new URLSearchParams({ limit: "1000" });
  if (s) params.set("search", s);
  if (type) params.set("object_type", type);
  if (severity) params.set("severity", severity);
  const q = useQuery({
    queryKey: ["objects", s, type, severity],
    queryFn: () => api.get<{ total: number; types: string[]; objects: AffectedObject[] }>(`/api/objects?${params}`),
    placeholderData: (prev) => prev,
  });

  if (q.isLoading) return <Loading />;
  if (q.error instanceof ApiError && q.error.status === 404) {
    return <><PageHeader title="Objets affectés" /><Card><Empty title="Aucun audit terminé" /></Card></>;
  }
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;

  return (
    <>
      <PageHeader title="Objets affectés" subtitle="Chaque ligne relie un objet AD à la vulnérabilité qui le concerne." />
      <Card pad={false} title={`${d.total} occurrence(s)${d.total > d.objects.length ? ` — ${d.objects.length} affichées` : ""}`} actions={
        <>
          <input className="input !w-64 !py-1" placeholder="Rechercher nom ou DN…" value={search} onChange={(e) => setSearch(e.target.value)} />
          <select className="input !w-auto !py-1" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">Tous types</option>{d.types.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <select className="input !w-auto !py-1" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Toutes sévérités</option>{SEVERITIES.map((x) => <option key={x} value={x}>{SEV_LABEL[x]}</option>)}
          </select>
        </>
      }>
        <Table head={["Nom", "Type", "Distinguished Name", "Vulnérabilité", "Sévérité", "Propriété", "Actuel", "Recommandé"]} empty={!d.objects.length}>
          {d.objects.map((o) => (
            <tr key={o.id} className="hover:bg-ink-850">
              <td className="td font-medium">{o.name}</td>
              <td className="td text-ink-300">{o.object_type}</td>
              <td className="td mono max-w-sm break-all text-ink-400">{display(o.distinguished_name)}</td>
              <td className="td"><Link to={`/vulnerabilities/${o.finding_id}`} className="hover:text-sky-300"><span className="mono text-ink-400">{o.check_id}</span> {o.check_title}</Link></td>
              <td className="td">{o.severity && <SeverityBadge severity={o.severity} />}</td>
              <td className="td mono">{display(o.attribute)}</td>
              <td className="td mono text-red-300">{display(o.current_value)}</td>
              <td className="td mono text-emerald-300">{display(o.recommended_value)}</td>
            </tr>
          ))}
        </Table>
      </Card>
    </>
  );
}
