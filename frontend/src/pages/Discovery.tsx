import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, ApiError } from "../api/client";
import type { ModuleStatus, Scan } from "../api/types";
import ScanLauncher from "../components/ScanLauncher";
import { Card, Empty, ErrorBox, Kpi, Loading, PageHeader, StatusBadge, Table, Tabs } from "../components/ui";
import { display, fmtDate } from "../lib/format";

type Rec = Record<string, unknown>;
interface DiscoveryData {
  scan: Scan;
  collector: Rec;
  collection: Record<string, ModuleStatus>;
  domain: Rec | null;
  password_policy: Rec | null;
  fine_grained_policies: Rec[];
  domain_controllers: (Rec & { host?: Rec | null })[];
  trusts: Rec[];
  sites: { name: string; subnets: string[] }[];
  subnets: { name: string; site: string | null }[];
  privileged_groups: { key: string; name: string; dn: string; direct: number; effective: number; members: Rec[] }[];
  gpos: { id: string; name: string; status: string | null; links: number; modified: string | null }[];
  ous: number;
  stats: Record<string, number>;
}

const STAT_LABEL: Record<string, string> = {
  users: "Utilisateurs", users_enabled: "Utilisateurs actifs", users_disabled: "Utilisateurs désactivés",
  users_inactive_90d: "Actifs inactifs > 90 j", users_password_never_expires: "Mot de passe sans expiration",
  users_with_spn: "Utilisateurs avec SPN", admin_count: "adminCount = 1", computers: "Ordinateurs",
  computers_enabled: "Ordinateurs actifs", domain_controllers: "Contrôleurs de domaine", gpos: "GPO", ous: "OU",
  trusts: "Approbations", service_accounts: "Comptes de service gérés", sites: "Sites", subnets: "Sous-réseaux",
  privileged_groups: "Groupes collectés", cert_authorities: "Autorités de certification", cert_templates: "Modèles de certificats",
};

const DOMAIN_FIELDS: [string, string][] = [
  ["dns_root", "Nom DNS"], ["netbios_name", "NetBIOS"], ["forest", "Forêt"], ["domain_mode", "Niveau fonctionnel domaine"],
  ["forest_mode", "Niveau fonctionnel forêt"], ["pdc_emulator", "Émulateur PDC"], ["sid", "SID du domaine"],
  ["machine_account_quota", "ms-DS-MachineAccountQuota"], ["recycle_bin_enabled", "Corbeille AD"],
  ["laps_legacy_schema", "Schéma LAPS (legacy)"], ["laps_windows_schema", "Schéma Windows LAPS"],
  ["sysvol_replication", "Réplication SYSVOL"], ["tombstone_lifetime", "Tombstone lifetime (j)"], ["ds_heuristics", "dSHeuristics"],
];

const PP_FIELDS: [string, string][] = [
  ["min_length", "Longueur minimale"], ["complexity_enabled", "Complexité"], ["reversible_encryption", "Chiffrement réversible"],
  ["lockout_threshold", "Seuil de verrouillage"], ["lockout_duration_minutes", "Durée de verrouillage (min)"],
  ["max_age_days", "Âge maximal (j)"], ["min_age_days", "Âge minimal (j)"], ["history_count", "Historique"],
];

function KV({ data, fields }: { data: Rec | null; fields: [string, string][] }) {
  if (!data) return <Empty title="Données non collectées" />;
  return (
    <dl className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] gap-x-4 gap-y-1.5 text-sm">
      {fields.map(([k, l]) => (
        <div key={k} className="contents">
          <dt className="text-ink-400">{l}</dt>
          <dd className="mono break-all text-ink-100">{typeof data[k] === "boolean" ? (data[k] ? "Oui" : "Non") : display(data[k])}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function Discovery() {
  const [tab, setTab] = useState<"overview" | "dcs" | "groups" | "gpo" | "topology" | "collection">("overview");
  const q = useQuery({ queryKey: ["discovery"], queryFn: () => api.get<DiscoveryData>("/api/discovery") });

  if (q.isLoading) return <Loading />;
  if (q.error instanceof ApiError && q.error.status === 404) {
    return (
      <>
        <PageHeader title="Découverte Active Directory" />
        <Card><Empty title="Aucune collecte disponible">Lancez une collecte pour inventorier l'annuaire (lecture seule).</Empty><ScanLauncher /></Card>
      </>
    );
  }
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;

  return (
    <>
      <PageHeader title="Découverte Active Directory"
        subtitle={<>Inventaire issu du scan #{d.scan.id} — collecte du {fmtDate(d.scan.collected_at)} par {display(d.collector.run_as)} depuis {display(d.collector.host)}</>} />
      <Tabs value={tab} onChange={setTab} items={[
        { id: "overview", label: "Vue d'ensemble" }, { id: "dcs", label: `Contrôleurs (${d.domain_controllers.length})` },
        { id: "groups", label: "Groupes privilégiés" }, { id: "gpo", label: `GPO (${d.gpos.length})` },
        { id: "topology", label: "Sites & approbations" }, { id: "collection", label: "Journal de collecte" },
      ]} />

      {tab === "overview" && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
            {Object.entries(d.stats).map(([k, v]) => <Kpi key={k} label={STAT_LABEL[k] ?? k} value={v} />)}
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Domaine"><KV data={d.domain} fields={DOMAIN_FIELDS} /></Card>
            <Card title="Politique de mot de passe par défaut">
              <KV data={d.password_policy} fields={PP_FIELDS} />
              {d.fine_grained_policies.length > 0 && (
                <div className="mt-4">
                  <p className="label">Stratégies affinées (PSO)</p>
                  <ul className="space-y-1 text-sm">
                    {d.fine_grained_policies.map((p, i) => (
                      <li key={i}>{display(p.name)} — longueur {display(p.min_length)}, précédence {display(p.precedence)}</li>
                    ))}
                  </ul>
                </div>
              )}
            </Card>
          </div>
        </div>
      )}

      {tab === "dcs" && (
        <Card pad={false}>
          <Table head={["Nom", "Site", "Système", "IPv4", "GC / RODC", "Rôles FSMO", "Accès hôte", "SMBv1", "Signature SMB", "Spooler"]} empty={!d.domain_controllers.length}>
            {d.domain_controllers.map((dc, i) => {
              const h = (dc.host ?? null) as Rec | null;
              const smb = (h?.smb ?? {}) as Rec;
              const sp = (h?.spooler ?? null) as Rec | null;
              return (
                <tr key={i}>
                  <td className="td font-medium">{display(dc.hostname)}</td>
                  <td className="td">{display(dc.site)}</td>
                  <td className="td">{display(dc.os)}</td>
                  <td className="td mono">{display(dc.ipv4)}</td>
                  <td className="td">{dc.is_global_catalog ? "GC" : "—"} {dc.is_read_only ? "· RODC" : ""}</td>
                  <td className="td text-xs">{(dc.fsmo_roles as string[] | undefined)?.join(", ") || "—"}</td>
                  <td className="td">{h ? (h.reachable ? <StatusBadge status="ok" /> : <span className="text-xs text-red-300" title={display(h.error)}>Injoignable</span>) : <span className="text-xs text-ink-400">Non collecté</span>}</td>
                  <td className="td">{display(smb.enable_smb1)}</td>
                  <td className="td">{display(smb.require_signing)}</td>
                  <td className="td">{sp ? display(sp.status) : "—"}</td>
                </tr>
              );
            })}
          </Table>
        </Card>
      )}

      {tab === "groups" && (
        <div className="grid gap-4 lg:grid-cols-2">
          {d.privileged_groups.map((g) => (
            <Card key={g.key} title={<>{g.name} <span className="ml-2 text-xs font-normal text-ink-400">{g.direct} direct(s) · {g.effective} effectif(s)</span></>} pad={false}>
              {g.members.length === 0 ? <Empty title="Aucun membre" /> : (
                <ul className="max-h-64 divide-y divide-ink-800 overflow-y-auto">
                  {g.members.map((m, i) => (
                    <li key={i} className="flex items-center justify-between gap-3 px-4 py-2 text-sm">
                      <span className="truncate">{display(m.name)} <span className="text-xs text-ink-400">({display(m.object_class)})</span></span>
                      <span className="truncate text-xs text-ink-400" title={(m.path as string[] | undefined)?.join(" → ")}>
                        {(m.path as string[] | undefined)?.length ? `via ${(m.path as string[]).join(" → ")}` : "membre direct"}
                        {m.enabled === false ? " · désactivé" : ""}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          ))}
        </div>
      )}

      {tab === "gpo" && (
        <Card pad={false}>
          <Table head={["Nom", "GUID", "État", "Liaisons", "Modifiée"]} empty={!d.gpos.length}>
            {d.gpos.map((g) => (
              <tr key={g.id}>
                <td className="td font-medium">{g.name}</td>
                <td className="td mono text-ink-400">{g.id}</td>
                <td className="td">{display(g.status)}</td>
                <td className="td tabular-nums">{g.links === 0 ? <span className="text-amber-300">0 (non liée)</span> : g.links}</td>
                <td className="td">{fmtDate(g.modified)}</td>
              </tr>
            ))}
          </Table>
        </Card>
      )}

      {tab === "topology" && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Relations d'approbation" pad={false}>
            <Table head={["Nom", "Direction", "Type", "Filtrage SID", "Auth. sélective"]} empty={!d.trusts.length}>
              {d.trusts.map((t, i) => (
                <tr key={i}>
                  <td className="td font-medium">{display(t.name)}</td>
                  <td className="td">{display(t.direction)}</td>
                  <td className="td">{display(t.trust_type)}{t.forest_transitive ? " (forêt)" : ""}</td>
                  <td className="td">{display(t.sid_filtering_quarantined)}</td>
                  <td className="td">{display(t.selective_authentication)}</td>
                </tr>
              ))}
            </Table>
          </Card>
          <Card title="Sites et sous-réseaux" pad={false}>
            <Table head={["Site", "Sous-réseaux"]} empty={!d.sites.length}>
              {d.sites.map((s) => (
                <tr key={s.name}>
                  <td className="td font-medium">{s.name}</td>
                  <td className="td mono text-xs">{s.subnets.join(", ") || <span className="text-amber-300">aucun</span>}</td>
                </tr>
              ))}
            </Table>
          </Card>
        </div>
      )}

      {tab === "collection" && (
        <Card title={`Collecteur ${display(d.collector.version)} — PowerShell ${display(d.collector.ps_version)}`} pad={false}>
          <Table head={["Module", "État", "Durée", "Objets", "Erreur / avertissements"]}>
            {Object.entries(d.collection).map(([k, m]) => (
              <tr key={k}>
                <td className="td mono">{k}</td>
                <td className="td"><StatusBadge status={m.status} /></td>
                <td className="td tabular-nums">{m.duration_ms != null ? `${(m.duration_ms / 1000).toFixed(1)} s` : "—"}</td>
                <td className="td tabular-nums">{display(m.count)}</td>
                <td className="td text-xs">
                  {m.error && <p className="text-red-300">{m.error}</p>}
                  {m.warnings?.slice(0, 5).map((w, i) => <p key={i} className="text-amber-200/80">{w}</p>)}
                  {(m.warnings?.length ?? 0) > 5 && <p className="text-ink-400">… {m.warnings.length - 5} autre(s)</p>}
                </td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
    </>
  );
}
