import { useMutation, useQuery } from "@tanstack/react-query";
import { Lock, Play } from "lucide-react";
import { useState } from "react";
import { api } from "../api/client";
import type { EngineStatus } from "../api/types";
import { Button, Card, CodeBlock, ErrorBox, Loading, Notice, PageHeader } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, display } from "../lib/format";

interface DiagResult { id: string; command: string; ok: boolean; output: string; error: string | null; duration_ms: number }

export default function PowerShell() {
  const { user } = useAuth();
  const st = useQuery({ queryKey: ["ps-status"], queryFn: () => api.get<EngineStatus>("/api/powershell/status") });
  const [results, setResults] = useState<DiagResult[]>([]);
  const run = useMutation({
    mutationFn: (id: string) => api.post<DiagResult>(`/api/powershell/diagnostics/${id}`),
    onSuccess: (r) => setResults((x) => [r, ...x].slice(0, 20)),
  });

  if (st.isLoading) return <Loading />;
  if (st.error) return <ErrorBox error={st.error} />;
  const s = st.data!;
  const yesNo = (v: boolean | null) => (v == null ? "—" : v ? "Oui" : "Non");

  return (
    <>
      <PageHeader title="Console PowerShell" subtitle="État du moteur d'exécution et diagnostics en lecture seule." />
      <div className="mb-4">
        <Notice><Lock className="mr-1 inline size-4" /> Par conception, cette console n'accepte aucune commande libre : une console web capable d'exécuter du PowerShell arbitraire
          sous l'identité du service constituerait une porte d'entrée vers la compromission du domaine. Seuls des diagnostics fixes, en lecture seule et journalisés, sont proposés.</Notice>
      </div>
      <div className="grid gap-4 xl:grid-cols-[380px_minmax(0,1fr)]">
        <div className="space-y-4">
          <Card title="Moteur PowerShell">
            <dl className="grid grid-cols-2 gap-y-1.5 text-sm">
              <dt className="text-ink-400">Disponible</dt><dd className={s.available ? "text-emerald-300" : "text-red-300"}>{yesNo(s.available)}</dd>
              <dt className="text-ink-400">Exécutable</dt><dd className="mono break-all">{display(s.executable)}</dd>
              <dt className="text-ink-400">Version</dt><dd>{display(s.version)}</dd>
              <dt className="text-ink-400">Serveur Windows</dt><dd>{yesNo(s.windows)}</dd>
              <dt className="text-ink-400">Module ActiveDirectory</dt><dd>{yesNo(s.ad_module)}</dd>
              <dt className="text-ink-400">Module GroupPolicy</dt><dd>{yesNo(s.gp_module)}</dd>
              <dt className="text-ink-400">Membre du domaine</dt><dd>{yesNo(s.domain_joined)}{s.dns_domain ? ` (${s.dns_domain})` : ""}</dd>
            </dl>
            {s.message && <p className="mt-3 text-xs text-amber-200/90">{s.message}</p>}
          </Card>
          <Card title="Diagnostics disponibles" pad={false}>
            <ul className="divide-y divide-ink-800">
              {s.diagnostics.map((d) => (
                <li key={d.id} className="flex items-center justify-between gap-3 px-4 py-2.5">
                  <div className="min-w-0">
                    <p className="text-sm">{d.label}</p>
                    <p className="mono truncate text-ink-400" title={d.command}>{d.command}</p>
                  </div>
                  <Button disabled={!s.available || !can(user?.role, "diagnostic.run")} loading={run.isPending && run.variables === d.id} onClick={() => run.mutate(d.id)}>
                    <Play className="size-3.5" />
                  </Button>
                </li>
              ))}
            </ul>
          </Card>
        </div>
        <Card title="Sortie">
          <ErrorBox error={run.error} />
          {results.length === 0 ? <p className="text-sm text-ink-400">Aucun diagnostic exécuté dans cette session.</p> : (
            <div className="space-y-4">
              {results.map((r, i) => (
                <div key={i}>
                  <p className="mb-1 text-xs text-ink-400">{r.ok ? "✔" : "✖"} <span className="mono">{r.command}</span> — {r.duration_ms} ms</p>
                  {r.error && <ErrorBox error={r.error} />}
                  <CodeBlock title="Sortie" code={r.output || "(vide)"} maxHeight={320} />
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
