import clsx from "clsx";
import {
  Activity, Bug, FileText, History, LayoutDashboard, LogOut, Network, Settings, ShieldCheck, Terminal, Users, Wrench,
} from "lucide-react";
import { NavLink, Outlet } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { useAuth } from "../lib/auth";
import { ROLE_LABEL } from "../lib/format";

const NAV = [
  { to: "/", label: "Tableau de bord", icon: LayoutDashboard, end: true },
  { to: "/discovery", label: "Découverte AD", icon: Network },
  { to: "/assessment", label: "Évaluation sécurité", icon: ShieldCheck },
  { to: "/vulnerabilities", label: "Vulnérabilités", icon: Bug },
  { to: "/objects", label: "Objets affectés", icon: Users },
  { to: "/remediation", label: "Centre de remédiation", icon: Wrench },
  { to: "/powershell", label: "Console PowerShell", icon: Terminal },
  { to: "/reports", label: "Rapports", icon: FileText },
  { to: "/history", label: "Historique des scans", icon: History },
  { to: "/settings", label: "Paramètres", icon: Settings },
];

const MODE_LABEL: Record<string, { label: string; cls: string }> = {
  analysis: { label: "Analyse seule", cls: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30" },
  assisted: { label: "Remédiation assistée", cls: "bg-amber-500/15 text-amber-200 ring-amber-500/30" },
  controlled: { label: "Exécution contrôlée", cls: "bg-red-500/15 text-red-300 ring-red-500/30" },
};

export default function Layout() {
  const { user, logout } = useAuth();
  const mode = useQuery({ queryKey: ["mode"], queryFn: () => api.get<{ mode: string; four_eyes: boolean }>("/api/remediation/mode") });
  const m = MODE_LABEL[mode.data?.mode ?? ""];

  return (
    <div className="flex h-full">
      <aside className="flex w-64 shrink-0 flex-col border-r border-ink-800 bg-ink-900/70">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <div className="grid size-9 place-items-center rounded-lg bg-gradient-to-br from-sky-500 to-indigo-600 shadow-lg shadow-sky-900/40">
            <Activity className="size-5 text-white" />
          </div>
          <div>
            <p className="text-sm font-semibold leading-tight">AD Sentinel</p>
            <p className="text-[11px] text-ink-400">Audit & remédiation AD</p>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 overflow-y-auto px-3">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end}
              className={({ isActive }) => clsx(
                "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition",
                isActive ? "bg-accent/15 text-sky-200 ring-1 ring-inset ring-accent/30" : "text-ink-300 hover:bg-ink-800 hover:text-ink-100",
              )}>
              <Icon className="size-4" /> {label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-ink-800 p-3">
          {m && (
            <div className={clsx("mb-3 rounded-md px-2.5 py-1.5 text-xs ring-1 ring-inset", m.cls)}>
              Mode : <strong>{m.label}</strong>
              {mode.data?.four_eyes && <span className="block text-[11px] opacity-80">Validation à 4 yeux active</span>}
            </div>
          )}
          <div className="flex items-center justify-between rounded-lg px-2 py-1.5">
            <div className="min-w-0">
              <p className="truncate text-sm font-medium">{user?.username}</p>
              <p className="text-[11px] text-ink-400">{user ? ROLE_LABEL[user.role] : ""}</p>
            </div>
            <button onClick={logout} title="Se déconnecter" className="rounded-md p-1.5 text-ink-400 hover:bg-ink-800 hover:text-ink-100">
              <LogOut className="size-4" />
            </button>
          </div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-[1500px] px-8 py-7">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
