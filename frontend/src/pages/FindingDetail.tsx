import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, ExternalLink, Wrench } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { FindingDetail as FD, Plan } from "../api/types";
import { Button, Card, CodeBlock, ErrorBox, Loading, Notice, PageHeader, SeverityBadge, StatusBadge, Table } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, display, STATUS_LABEL } from "../lib/format";

function Section({ title, children }: { title: string; children: ReactNode }) {
  if (!children) return null;
  return (
    <div>
      <p className="label">{title}</p>
      <div className="whitespace-pre-line text-sm leading-relaxed text-ink-100">{children}</div>
    </div>
  );
}

export default function FindingDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { user } = useAuth();
  const q = useQuery({ queryKey: ["finding", id], queryFn: () => api.get<FD>(`/api/findings/${id}`) });
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const create = useMutation({
    mutationFn: (f: FD) => api.post<Plan>("/api/remediation/plans", {
      scan_id: f.scan_id, finding_ids: [f.id], object_ids: selected.size ? [...selected] : null,
      name: `${f.check_id} — ${f.title}`.slice(0, 200),
    }),
    onSuccess: (p) => nav(`/remediation/plans/${p.id}`),
  });

  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const f = q.data!;
  const c = f.check;
  const toggle = (oid: number) => setSelected((s) => { const n = new Set(s); if (n.has(oid)) n.delete(oid); else n.add(oid); return n; });
  const allSel = f.objects.length > 0 && selected.size === f.objects.length;
  const { collection_commands, ...evidenceRest } = f.evidence as Record<string, unknown>;

  return (
    <>
      <Link to="/vulnerabilities" className="mb-3 inline-flex items-center gap-1 text-xs text-ink-400 hover:text-ink-100"><ArrowLeft className="size-3.5" /> Vulnérabilités</Link>
      <PageHeader title={f.title}
        subtitle={<span className="flex flex-wrap items-center gap-2"><span className="mono">{f.check_id}</span> · {f.category_label} · <SeverityBadge severity={f.severity} /> <StatusBadge status={f.status} /> · scan #{f.scan_id}</span>}
        actions={f.status === "fail" && can(user?.role, "remediation.plan") && (
          <Button variant="primary" onClick={() => create.mutate(f)} loading={create.isPending} disabled={!f.objects.length}>
            <Wrench className="size-4" /> {selected.size ? `Planifier la remédiation (${selected.size} objet(s))` : "Planifier la remédiation (tous les objets)"}
          </Button>
        )} />
      <div className="mb-4"><ErrorBox error={create.error} /></div>
      {f.message && <div className="mb-4"><Notice tone={f.status === "fail" ? "warn" : "info"}>{f.message}</Notice></div>}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <Card title="Description et analyse">
          {c ? (
            <div className="space-y-4">
              <Section title="Description">{c.description}</Section>
              <Section title="Explication technique">{c.technical_details}</Section>
              <Section title="Risque technique">{c.risk}</Section>
              <Section title="Impact métier">{c.business_risk}</Section>
              <Section title="Conditions de détection">{c.detection}</Section>
            </div>
          ) : <p className="text-sm text-ink-400">Contrôle retiré du catalogue.</p>}
        </Card>
        <Card title="Recommandation">
          {c && (
            <div className="space-y-4">
              <Section title="Correctif recommandé">{c.recommendation}</Section>
              <Section title="Prérequis">{c.prerequisites.length ? <ul className="list-disc space-y-1 pl-4">{c.prerequisites.map((p, i) => <li key={i}>{p}</li>)}</ul> : null}</Section>
              <Section title="Risque de régression">{c.regression_risk}</Section>
              <Section title="Procédure de validation">{c.validation_procedure}</Section>
              {c.references.length > 0 && (
                <div>
                  <p className="label">Références</p>
                  <ul className="space-y-1 text-sm">
                    {c.references.map((r) => (
                      <li key={r.url}><a href={r.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-sky-300 hover:underline">{r.title} <ExternalLink className="size-3" /></a></li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </Card>
      </div>

      <Card className="mt-4" pad={false} title={`Objets concernés (${f.objects.length})`}>
        <Table head={[
          <input key="all" type="checkbox" checked={allSel} onChange={() => setSelected(allSel ? new Set() : new Set(f.objects.map((o) => o.id)))} />,
          "Nom", "Type", "Distinguished Name", "Domaine", "Propriété vulnérable", "Valeur actuelle", "Valeur recommandée",
        ]} empty={!f.objects.length}>
          {f.objects.map((o) => (
            <tr key={o.id} className="hover:bg-ink-850">
              <td className="td"><input type="checkbox" checked={selected.has(o.id)} onChange={() => toggle(o.id)} /></td>
              <td className="td font-medium">{o.name}</td>
              <td className="td text-ink-300">{o.object_type}</td>
              <td className="td mono max-w-md break-all text-ink-300">{display(o.distinguished_name)}</td>
              <td className="td">{display(o.domain)}</td>
              <td className="td mono">{display(o.attribute)}</td>
              <td className="td mono text-red-300">{display(o.current_value)}</td>
              <td className="td mono text-emerald-300">{display(o.recommended_value)}</td>
            </tr>
          ))}
        </Table>
      </Card>

      <div className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Card title="Preuve technique">
          <p className="mb-2 text-xs text-ink-400">Données brutes ayant conduit au résultat (snapshot horodaté et haché).</p>
          <CodeBlock title="JSON" code={JSON.stringify(evidenceRest, null, 2)} maxHeight={360} />
        </Card>
        <Card title="Commandes utilisées (collecte en lecture seule)">
          <ul className="mono space-y-1 break-all text-ink-300">
            {((collection_commands as string[] | undefined) ?? c?.collection_commands ?? []).map((x, i) => <li key={i}>{x}</li>)}
          </ul>
          {f.actions.length > 0 && (
            <div className="mt-5">
              <p className="label">Actions de remédiation liées</p>
              <ul className="space-y-1 text-sm">
                {f.actions.map((a) => (
                  <li key={a.id} className="flex items-center gap-2">
                    <StatusBadge status={a.status} />
                    <Link to={`/remediation/plans/${a.plan_id}`} className="text-sky-300 hover:underline">#{a.id} {a.target_name}</Link>
                    <span className="text-xs text-ink-400">{STATUS_LABEL[a.status]}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
