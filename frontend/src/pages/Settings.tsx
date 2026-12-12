import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck, UserPlus } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { AuditEntry, Role, SettingsData, User } from "../api/types";
import { Button, Card, ErrorBox, Field, Loading, Notice, PageHeader, Table, Tabs } from "../components/ui";
import { useAuth } from "../lib/auth";
import { can, fmtDate, ROLE_LABEL } from "../lib/format";

const THRESHOLD_LABEL: Record<string, string> = {
  inactive_days: "Inactivité d'un compte (jours)", privileged_inactive_days: "Inactivité d'un compte privilégié (jours)",
  service_password_max_age_days: "Âge max. mot de passe compte de service (jours)", krbtgt_max_age_days: "Âge max. mot de passe krbtgt (jours)",
  admin_password_max_age_days: "Âge max. mot de passe administrateur (jours)", min_password_length: "Longueur minimale de mot de passe",
  dc_patch_max_age_days: "Ancienneté max. du dernier correctif DC (jours)", domain_admins_max_members: "Nombre max. d'Admins du domaine",
  admincount_is_privileged: "Considérer adminCount=1 comme privilégié",
  computer_password_max_age_days: "Âge max. mot de passe machine (jours)", builtin_admin_recent_days: "Usage récent du compte Administrator intégré (jours)",
  smartcard_password_max_age_days: "Âge max. du secret des comptes à carte à puce (jours)", backup_max_age_days: "Ancienneté max. de la dernière sauvegarde AD (jours)",
};

function General() {
  const { user } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["settings"], queryFn: () => api.get<SettingsData>("/api/settings") });
  const [s, setS] = useState<SettingsData | null>(null);
  useEffect(() => { if (q.data) setS(q.data); }, [q.data]);
  const save = useMutation({
    mutationFn: (v: SettingsData) => api.put<SettingsData>("/api/settings", {
      thresholds: v.thresholds, remediation_mode: v.remediation_mode, four_eyes: v.four_eyes, collector: v.collector, report_redaction: v.report_redaction,
    }),
    onSuccess: () => { for (const k of ["settings", "mode"]) void qc.invalidateQueries({ queryKey: [k] }); },
  });
  if (q.isLoading || !s) return <Loading />;
  const editable = can(user?.role, "settings.manage");
  const set = (patch: Partial<SettingsData>) => setS({ ...s, ...patch });

  return (
    <div className="space-y-4">
      {!editable && <Notice>Lecture seule : la modification des paramètres est réservée aux administrateurs.</Notice>}
      <fieldset disabled={!editable} className="space-y-4">
        <Card title="Mode de remédiation">
          <div className="grid gap-3 md:grid-cols-3">
            {([
              ["analysis", "Analyse seule", "Aucune modification possible. Génération et export des scripts pour revue."],
              ["assisted", "Remédiation assistée", "Approbation des actions et export pour exécution manuelle par un administrateur."],
              ["controlled", "Exécution contrôlée", "Exécution par AD Sentinel après approbation et confirmation explicite."],
            ] as const).map(([id, l, d]) => (
              <label key={id} className={`cursor-pointer rounded-lg border p-3 ${s.remediation_mode === id ? "border-accent bg-accent/10" : "border-ink-700 hover:border-ink-600"}`}>
                <input type="radio" className="mr-2" checked={s.remediation_mode === id} onChange={() => set({ remediation_mode: id })} />
                <span className="text-sm font-medium">{l}</span>
                <p className="mt-1 text-xs text-ink-400">{d}</p>
              </label>
            ))}
          </div>
          {s.remediation_mode === "controlled" && (
            <div className="mt-3"><Notice tone="danger"><ShieldAlert className="mr-1 inline size-4" /> En mode contrôlé, le compte de service d'AD Sentinel doit disposer des droits d'écriture nécessaires. Préférez un compte dédié à privilèges limités et activés juste-à-temps.</Notice></div>
          )}
          <label className="mt-4 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={s.four_eyes} onChange={(e) => set({ four_eyes: e.target.checked })} />
            Validation à quatre yeux (l'approbateur doit être différent du demandeur)
          </label>
        </Card>

        <Card title="Seuils de détection">
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {Object.entries(s.thresholds).map(([k, v]) => (
              <Field key={k} label={THRESHOLD_LABEL[k] ?? k}>
                {typeof v === "boolean" ? (
                  <input type="checkbox" checked={v} onChange={(e) => set({ thresholds: { ...s.thresholds, [k]: e.target.checked } })} />
                ) : (
                  <input className="input" type="number" min={1} max={3650} value={v}
                    onChange={(e) => set({ thresholds: { ...s.thresholds, [k]: Number(e.target.value) } })} />
                )}
              </Field>
            ))}
          </div>
          <p className="mt-3 text-xs text-ink-400">Les seuils s'appliquent aux prochaines analyses ; les résultats enregistrés ne sont pas recalculés.</p>
        </Card>

        <Card title="Collecte">
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Contrôleur de domaine cible" hint="Vide = découverte automatique.">
              <input className="input" value={s.collector.server} placeholder="dc01.contoso.local" onChange={(e) => set({ collector: { ...s.collector, server: e.target.value } })} />
            </Field>
            <div>
              <span className="label">Modules collectés (aucun coché = tous)</span>
              <div className="flex flex-wrap gap-3 text-sm">
                {(q.data?.collector_modules ?? []).map((m) => (
                  <label key={m} className="flex items-center gap-1.5">
                    <input type="checkbox" checked={s.collector.modules.includes(m)}
                      onChange={(e) => set({ collector: { ...s.collector, modules: e.target.checked ? [...s.collector.modules, m] : s.collector.modules.filter((x) => x !== m) } })} />
                    {m}
                  </label>
                ))}
              </div>
            </div>
          </div>
          <label className="mt-4 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={s.collector.skip_host_checks} onChange={(e) => set({ collector: { ...s.collector, skip_host_checks: e.target.checked } })} />
            Ne pas interroger les DC à distance (registre, SMB, services) — les contrôles concernés seront « non évalués »
          </label>
          <label className="mt-2 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={s.report_redaction} onChange={(e) => set({ report_redaction: e.target.checked })} />
            Masquer par défaut les DN et SID dans les rapports exportés
          </label>
        </Card>
      </fieldset>
      {editable && (
        <div className="flex items-center gap-3">
          <Button variant="primary" loading={save.isPending} onClick={() => save.mutate(s)}>Enregistrer</Button>
          {save.isSuccess && <span className="text-sm text-emerald-300">Paramètres enregistrés (action journalisée).</span>}
        </div>
      )}
      <ErrorBox error={save.error} />
    </div>
  );
}

function Users() {
  const { user: me } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/api/users") });
  const [n, setN] = useState({ username: "", password: "", role: "viewer" as Role });
  const inv = () => void qc.invalidateQueries({ queryKey: ["users"] });
  const create = useMutation({ mutationFn: () => api.post<User>("/api/users", n), onSuccess: () => { setN({ username: "", password: "", role: "viewer" }); inv(); } });
  const patch = useMutation({ mutationFn: ({ id, body }: { id: number; body: Partial<User> }) => api.patch<User>(`/api/users/${id}`, body), onSuccess: inv });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;

  return (
    <div className="space-y-4">
      <Card title="Comptes de la plateforme" pad={false}>
        <Table head={["Identifiant", "Rôle", "Actif", "Dernière connexion"]}>
          {q.data!.map((u) => (
            <tr key={u.id}>
              <td className="td font-medium">{u.username}{u.id === me?.id && <span className="ml-2 text-xs text-ink-400">(vous)</span>}</td>
              <td className="td">
                <select className="input !w-auto !py-1" value={u.role} disabled={u.id === me?.id} onChange={(e) => patch.mutate({ id: u.id, body: { role: e.target.value as Role } })}>
                  {(Object.keys(ROLE_LABEL) as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                </select>
              </td>
              <td className="td"><input type="checkbox" checked={u.active} disabled={u.id === me?.id} onChange={(e) => patch.mutate({ id: u.id, body: { active: e.target.checked } })} /></td>
              <td className="td">{fmtDate(u.last_login)}</td>
            </tr>
          ))}
        </Table>
      </Card>
      <ErrorBox error={patch.error} />
      <Card title="Nouveau compte">
        <div className="grid gap-3 md:grid-cols-[1fr_1fr_200px_auto] md:items-end">
          <Field label="Identifiant"><input className="input" value={n.username} onChange={(e) => setN({ ...n, username: e.target.value })} /></Field>
          <Field label="Mot de passe initial"><input className="input" type="password" autoComplete="new-password" value={n.password} onChange={(e) => setN({ ...n, password: e.target.value })} /></Field>
          <Field label="Rôle">
            <select className="input" value={n.role} onChange={(e) => setN({ ...n, role: e.target.value as Role })}>
              {(Object.keys(ROLE_LABEL) as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
            </select>
          </Field>
          <Button variant="primary" loading={create.isPending} onClick={() => create.mutate()}><UserPlus className="size-4" /> Créer</Button>
        </div>
        <p className="mt-2 text-xs text-ink-400">Lecteur : consultation · Auditeur : audits et rapports · Opérateur : préparation des plans · Administrateur : approbation, exécution, paramètres.</p>
        <div className="mt-2"><ErrorBox error={create.error} /></div>
      </Card>
    </div>
  );
}

function Audit() {
  const q = useQuery({ queryKey: ["audit"], queryFn: () => api.get<{ chain_valid: boolean; first_broken_id: number | null; entries: AuditEntry[] }>("/api/audit?limit=500") });
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorBox error={q.error} />;
  const d = q.data!;
  return (
    <div className="space-y-4">
      {d.chain_valid
        ? <Notice tone="ok"><ShieldCheck className="mr-1 inline size-4" /> Chaîne d'intégrité du journal vérifiée : aucune entrée modifiée ou supprimée.</Notice>
        : <Notice tone="danger"><ShieldAlert className="mr-1 inline size-4" /> Intégrité du journal rompue à partir de l'entrée #{d.first_broken_id} : le journal a été altéré.</Notice>}
      <Card pad={false} title={`${d.entries.length} dernières entrées`}>
        <Table head={["#", "Horodatage", "Utilisateur", "Action", "Cible", "Détails", "IP"]}>
          {d.entries.map((e) => (
            <tr key={e.id}>
              <td className="td mono text-ink-400">{e.id}</td>
              <td className="td whitespace-nowrap">{fmtDate(e.ts)}</td>
              <td className="td">{e.username}</td>
              <td className="td mono">{e.action}</td>
              <td className="td mono text-xs">{e.target ?? "—"}</td>
              <td className="td mono max-w-md truncate text-xs text-ink-400" title={JSON.stringify(e.details)}>{JSON.stringify(e.details)}</td>
              <td className="td mono text-xs">{e.source_ip ?? "—"}</td>
            </tr>
          ))}
        </Table>
      </Card>
    </div>
  );
}

export default function SettingsPage() {
  const { user } = useAuth();
  const [tab, setTab] = useState<"general" | "users" | "audit">("general");
  const admin = can(user?.role, "users.manage");
  return (
    <>
      <PageHeader title="Paramètres" />
      <Tabs value={tab} onChange={setTab} items={[
        { id: "general", label: "Général" },
        ...(admin ? [{ id: "users" as const, label: "Utilisateurs & rôles" }, { id: "audit" as const, label: "Journal d'audit" }] : []),
      ]} />
      {tab === "general" && <General />}
      {tab === "users" && admin && <Users />}
      {tab === "audit" && admin && <Audit />}
    </>
  );
}
