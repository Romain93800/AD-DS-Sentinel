import clsx from "clsx";
import { AlertTriangle, Check, Copy, Inbox, Loader2 } from "lucide-react";
import { useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { SEV_COLOR, SEV_LABEL, STATUS_LABEL } from "../lib/format";

export function Card({ title, actions, children, className, pad = true }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={clsx("card min-w-0", className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-ink-700/60 px-4 py-3">
          <h2 className="text-sm font-semibold text-ink-100">{title}</h2>
          <div className="flex items-center gap-2">{actions}</div>
        </header>
      )}
      <div className={clsx(pad && "p-4")}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-ink-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

type BtnVariant = "primary" | "secondary" | "danger" | "ghost" | "success";
export function Button({ variant = "secondary", loading, className, children, ...rest }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnVariant; loading?: boolean }) {
  return (
    <button
      {...rest}
      disabled={rest.disabled || loading}
      className={clsx(
        "inline-flex items-center justify-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-45",
        variant === "primary" && "bg-accent text-white hover:bg-sky-400",
        variant === "secondary" && "border border-ink-600 bg-ink-800 text-ink-100 hover:bg-ink-700",
        variant === "danger" && "bg-red-600 text-white hover:bg-red-500",
        variant === "success" && "bg-emerald-600 text-white hover:bg-emerald-500",
        variant === "ghost" && "text-ink-300 hover:bg-ink-800 hover:text-ink-100",
        className,
      )}
    >
      {loading && <Loader2 className="size-4 animate-spin" />}
      {children}
    </button>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const c = SEV_COLOR[severity] ?? "#94a3b8";
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold"
      style={{ color: c, background: `${c}1f`, boxShadow: `inset 0 0 0 1px ${c}55` }}>
      <span className="size-1.5 rounded-full" style={{ background: c }} />
      {SEV_LABEL[severity] ?? severity}
    </span>
  );
}

const STATUS_TONE: Record<string, string> = {
  fail: "text-red-300 bg-red-500/10 ring-red-500/30",
  failed: "text-red-300 bg-red-500/10 ring-red-500/30",
  error: "text-red-300 bg-red-500/10 ring-red-500/30",
  rollback_failed: "text-red-300 bg-red-500/10 ring-red-500/30",
  verification_failed: "text-orange-300 bg-orange-500/10 ring-orange-500/30",
  partial: "text-orange-300 bg-orange-500/10 ring-orange-500/30",
  pass: "text-emerald-300 bg-emerald-500/10 ring-emerald-500/30",
  verified: "text-emerald-300 bg-emerald-500/10 ring-emerald-500/30",
  succeeded: "text-emerald-300 bg-emerald-500/10 ring-emerald-500/30",
  completed: "text-emerald-300 bg-emerald-500/10 ring-emerald-500/30",
  ok: "text-emerald-300 bg-emerald-500/10 ring-emerald-500/30",
  approved: "text-sky-300 bg-sky-500/10 ring-sky-500/30",
  running: "text-sky-300 bg-sky-500/10 ring-sky-500/30",
  pending: "text-amber-200 bg-amber-500/10 ring-amber-500/30",
};
export function StatusBadge({ status }: { status: string }) {
  return (
    <span className={clsx("inline-flex rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset",
      STATUS_TONE[status] ?? "text-ink-300 bg-ink-700/40 ring-ink-600")}>
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}

export function Kpi({ label, value, hint, color, icon }: { label: string; value: ReactNode; hint?: ReactNode; color?: string; icon?: ReactNode }) {
  return (
    <div className="card relative overflow-hidden p-4">
      <div className="flex items-start justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-ink-400">{label}</p>
        {icon && <span className="text-ink-400">{icon}</span>}
      </div>
      <p className="mt-2 text-2xl font-semibold tabular-nums" style={color ? { color } : undefined}>{value}</p>
      {hint && <p className="mt-1 text-xs text-ink-400">{hint}</p>}
      {color && <span className="absolute inset-x-0 bottom-0 h-0.5" style={{ background: color, opacity: 0.6 }} />}
    </div>
  );
}

export function Empty({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
      <span className="text-ink-600">{icon ?? <Inbox className="size-9" />}</span>
      <p className="text-sm font-medium text-ink-300">{title}</p>
      {children && <div className="max-w-xl text-sm text-ink-400">{children}</div>}
    </div>
  );
}

export function Loading() {
  return (
    <div className="flex items-center justify-center gap-2 py-16 text-sm text-ink-400">
      <Loader2 className="size-4 animate-spin" /> Chargement…
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const msg = error instanceof Error ? error.message : String(error);
  return (
    <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" /> <span className="whitespace-pre-wrap">{msg}</span>
    </div>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "danger" | "ok"; children: ReactNode }) {
  return (
    <div className={clsx("rounded-lg border px-3 py-2 text-sm",
      tone === "info" && "border-sky-500/30 bg-sky-500/10 text-sky-100",
      tone === "warn" && "border-amber-500/30 bg-amber-500/10 text-amber-100",
      tone === "danger" && "border-red-500/30 bg-red-500/10 text-red-100",
      tone === "ok" && "border-emerald-500/30 bg-emerald-500/10 text-emerald-100")}>
      {children}
    </div>
  );
}

export function CodeBlock({ code, title, maxHeight = 420 }: { code: string; title?: string; maxHeight?: number }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="overflow-hidden rounded-lg border border-ink-700 bg-ink-950">
      <div className="flex items-center justify-between border-b border-ink-700 bg-ink-900 px-3 py-1.5">
        <span className="text-xs text-ink-400">{title ?? "PowerShell"}</span>
        <button
          className="inline-flex items-center gap-1 text-xs text-ink-400 hover:text-ink-100"
          onClick={() => { void navigator.clipboard.writeText(code); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
        >
          {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />} {copied ? "Copié" : "Copier"}
        </button>
      </div>
      <pre className="mono overflow-auto p-3 leading-relaxed text-ink-100" style={{ maxHeight }}>{code}</pre>
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-ink-400">{hint}</span>}
    </label>
  );
}

export function Tabs<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: { id: T; label: ReactNode }[] }) {
  return (
    <div className="mb-4 flex flex-wrap gap-1 border-b border-ink-700">
      {items.map((it) => (
        <button key={it.id} onClick={() => onChange(it.id)}
          className={clsx("-mb-px border-b-2 px-3 py-2 text-sm transition",
            value === it.id ? "border-accent text-ink-100" : "border-transparent text-ink-400 hover:text-ink-100")}>
          {it.label}
        </button>
      ))}
    </div>
  );
}

export function Modal({ open, title, onClose, children, footer }: { open: boolean; title: string; onClose: () => void; children: ReactNode; footer?: ReactNode }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm" onMouseDown={onClose}>
      <div className="card w-full max-w-lg" onMouseDown={(e) => e.stopPropagation()}>
        <header className="border-b border-ink-700 px-5 py-3 text-sm font-semibold">{title}</header>
        <div className="space-y-3 px-5 py-4 text-sm">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-ink-700 px-5 py-3">{footer}</footer>}
      </div>
    </div>
  );
}

export function Table({ head, children, empty }: { head: ReactNode[]; children: ReactNode; empty?: boolean }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse">
        <thead className="border-b border-ink-700 bg-ink-850/60">
          <tr>{head.map((h, i) => <th key={i} className="th">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-ink-800">{children}</tbody>
      </table>
      {empty && <Empty title="Aucun élément" />}
    </div>
  );
}
