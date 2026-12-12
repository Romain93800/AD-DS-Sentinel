import { useQuery } from "@tanstack/react-query";
import { AlertOctagon, Boxes, CheckCircle2, ClipboardList, Gauge, ShieldAlert } from "lucide-react";
import { Link } from "react-router-dom";
import {
  Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api } from "../api/client";
import type { Dashboard as D } from "../api/types";
import ScanLauncher from "../components/ScanLauncher";
import { Card, Empty, ErrorBox, Kpi, Loading, PageHeader, SeverityBadge } from "../components/ui";
import { fmtDate, RISK_LABEL, scoreColor, SEV_COLOR, SEV_LABEL, SEVERITIES, STATUS_LABEL } from "../lib/format";

const tooltipStyle = { background: "#0b1120", border: "1px solid #1e2a45", borderRadius: 8, fontSize: 12, color: "#e2e8f5" };
const axis = { stroke: "#7d8bab", fontSize: 11, tickLine: false, axisLine: false } as const;

function ScoreGauge({ score, risk }: { score: number; risk: string }) {
  const c = scoreColor(score);
  const r = 70, circ = Math.PI * r;
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 180 110" className="w-56">
        <path d="M20 95 A70 70 0 0 1 160 95" fill="none" stroke="#1e2a45" strokeWidth="14" strokeLinecap="round" />
        <path d="M20 95 A70 70 0 0 1 160 95" fill="none" stroke={c} strokeWidth="14" strokeLinecap="round"
          strokeDasharray={`${(score / 100) * circ} ${circ}`} />
        <text x="90" y="82" textAnchor="middle" fill={c} fontSize="36" fontWeight="700">{score}</text>
        <text x="90" y="102" textAnchor="middle" fill="#7d8bab" fontSize="11">/ 100</text>
      </svg>
      <span className="mt-1 rounded-full px-3 py-1 text-xs font-semibold" style={{ color: c, background: `${c}1f` }}>
        {RISK_LABEL[risk] ?? risk}
      </span>
    </div>
  );
}

export default function Dashboard() {
  const q = useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<D>("/api/dashboard") });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;

  if (!d.scan) {
    return (
      <>
        <PageHeader title="Tableau de bord" subtitle="Aucun audit n'a encore été réalisé." />
        <Card>
          <Empty title="Aucune donnée d'audit" icon={<ShieldAlert className="size-10" />}>
            AD Sentinel n'affiche que des résultats issus d'une collecte réelle de votre Active Directory.
            Lancez une collecte live ou importez un snapshot produit par le collecteur PowerShell.
          </Empty>
          <div className="mx-auto max-w-3xl pb-4"><ScanLauncher /></div>
        </Card>
      </>
    );
  }

  const s = d.scan;
  const sum = s.summary!;
  const sevData = SEVERITIES.map((k) => ({ name: SEV_LABEL[k], key: k, value: sum.counts[k] })).filter((x) => x.value > 0);
  const history = d.history.map((h) => ({ ...h, label: fmtDate(h.date, false) }));
  const remediation = Object.entries(d.remediation).map(([k, v]) => ({ name: STATUS_LABEL[k] ?? k, value: v }));
  const notEval = sum.not_evaluated + sum.errors;

  return (
    <>
      <PageHeader
        title="Tableau de bord"
        subtitle={<>Domaine <strong className="text-ink-100">{s.domain}</strong> · collecte du {fmtDate(s.collected_at)} · scan #{s.id} ({s.source === "live" ? "collecte live" : "snapshot importé"})</>}
      />

      <div className="grid gap-4 xl:grid-cols-[320px_1fr]">
        <Card title="Score de sécurité">
          <ScoreGauge score={s.score ?? 0} risk={s.risk_level ?? ""} />
          <dl className="mt-5 grid grid-cols-2 gap-y-2 text-sm">
            <dt className="text-ink-400">Contrôles conformes</dt><dd className="text-right tabular-nums">{sum.passed_checks}</dd>
            <dt className="text-ink-400">Contrôles en échec</dt><dd className="text-right tabular-nums">{sum.failed_checks}</dd>
            <dt className="text-ink-400">Non évalués</dt><dd className="text-right tabular-nums">{notEval}</dd>
            <dt className="text-ink-400">Non implémentés</dt><dd className="text-right tabular-nums">{sum.not_implemented}</dd>
            <dt className="text-ink-400">Couverture</dt><dd className="text-right tabular-nums">{sum.coverage} %</dd>
          </dl>
          {notEval > 0 && (
            <p className="mt-3 text-xs text-amber-200/80">
              {notEval} contrôle(s) n'ont pas pu être évalués faute de données collectées : ils ne sont pas comptés comme conformes.
            </p>
          )}
        </Card>

        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-3 2xl:grid-cols-6">
            {SEVERITIES.map((k) => (
              <Kpi key={k} label={`Vuln. ${SEV_LABEL[k].toLowerCase()}s`} value={sum.counts[k]} color={SEV_COLOR[k]} />
            ))}
            <Kpi label="Objets affectés" value={sum.affected_objects} icon={<Boxes className="size-4" />} />
            <Kpi label="Remédiations" value={d.done_actions ?? 0} hint={`${d.pending_actions ?? 0} en attente`} icon={<CheckCircle2 className="size-4" />} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Évolution du score">
              {history.length < 2 ? (
                <Empty title="Un seul audit disponible" icon={<Gauge className="size-8" />}>La tendance apparaîtra après le prochain audit.</Empty>
              ) : (
                <ResponsiveContainer width="100%" height={200}>
                  <LineChart data={history} margin={{ left: -20, right: 8, top: 8 }}>
                    <CartesianGrid stroke="#1e2a45" vertical={false} />
                    <XAxis dataKey="label" {...axis} />
                    <YAxis domain={[0, 100]} {...axis} />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Line type="monotone" dataKey="score" name="Score" stroke="#0ea5e9" strokeWidth={2} dot={{ r: 3 }} />
                  </LineChart>
                </ResponsiveContainer>
              )}
            </Card>
            <Card title="Répartition par sévérité">
              {sevData.length === 0 ? (
                <Empty title="Aucune vulnérabilité détectée" icon={<CheckCircle2 className="size-8 text-emerald-500" />} />
              ) : (
                <div className="flex items-center">
                  <ResponsiveContainer width="55%" height={200}>
                    <PieChart>
                      <Pie data={sevData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={2} stroke="none">
                        {sevData.map((x) => <Cell key={x.key} fill={SEV_COLOR[x.key]} />)}
                      </Pie>
                      <Tooltip contentStyle={tooltipStyle} />
                    </PieChart>
                  </ResponsiveContainer>
                  <ul className="flex-1 space-y-2 text-sm">
                    {sevData.map((x) => (
                      <li key={x.key} className="flex items-center justify-between">
                        <span className="flex items-center gap-2"><span className="size-2.5 rounded-sm" style={{ background: SEV_COLOR[x.key] }} />{x.name}</span>
                        <span className="tabular-nums text-ink-300">{x.value}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </Card>
          </div>
        </div>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Card title="Top 10 des risques" actions={<Link to="/vulnerabilities" className="text-xs text-sky-300 hover:underline">Tout voir</Link>} pad={false}>
          {(d.top_risks ?? []).length === 0 ? <Empty title="Aucune vulnérabilité" /> : (
            <ul className="divide-y divide-ink-800">
              {d.top_risks!.map((f) => (
                <li key={f.id}>
                  <Link to={`/vulnerabilities/${f.id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-ink-850">
                    <SeverityBadge severity={f.severity} />
                    <span className="mono text-ink-400">{f.check_id}</span>
                    <span className="flex-1 truncate text-sm">{f.title}</span>
                    <span className="text-xs tabular-nums text-ink-400">{f.affected_count} obj.</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <div className="space-y-4">
          <Card title="Vulnérabilités par catégorie">
            {(d.by_category ?? []).length === 0 ? <Empty title="Aucune vulnérabilité" /> : (
              <ResponsiveContainer width="100%" height={Math.max(160, (d.by_category!.length) * 34)}>
                <BarChart data={d.by_category} layout="vertical" margin={{ left: 10, right: 10 }}>
                  <XAxis type="number" allowDecimals={false} {...axis} />
                  <YAxis type="category" dataKey="label" width={150} {...axis} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#141d33" }} />
                  {SEVERITIES.map((k) => <Bar key={k} dataKey={k} name={SEV_LABEL[k]} stackId="a" fill={SEV_COLOR[k]} />)}
                </BarChart>
              </ResponsiveContainer>
            )}
          </Card>
          <Card title="État des remédiations" actions={<ClipboardList className="size-4 text-ink-400" />}>
            {remediation.length === 0 ? (
              <Empty title="Aucune action de remédiation planifiée" icon={<AlertOctagon className="size-8" />}>
                Créez un plan depuis une vulnérabilité ou le centre de remédiation.
              </Empty>
            ) : (
              <ResponsiveContainer width="100%" height={180}>
                <BarChart data={remediation} margin={{ left: -20 }}>
                  <CartesianGrid stroke="#1e2a45" vertical={false} />
                  <XAxis dataKey="name" {...axis} />
                  <YAxis allowDecimals={false} {...axis} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#141d33" }} />
                  <Bar dataKey="value" name="Actions" fill="#0ea5e9" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
