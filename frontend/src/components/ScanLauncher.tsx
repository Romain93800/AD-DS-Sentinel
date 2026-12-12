import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Play, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { api } from "../api/client";
import type { Scan } from "../api/types";
import { useAuth } from "../lib/auth";
import { can } from "../lib/format";
import { Button, ErrorBox, Notice } from "./ui";

/** Launch a live collection (Windows server only) or import a snapshot produced by the collector. */
export default function ScanLauncher({ compact = false }: { compact?: boolean }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);
  const [label, setLabel] = useState("");
  const [info, setInfo] = useState<string | null>(null);
  const status = useQuery({ queryKey: ["ps-status"], queryFn: () => api.get<{ available: boolean; message?: string }>("/api/powershell/status") });

  const refresh = () => {
    for (const k of ["dashboard", "scans", "checks", "findings", "objects", "discovery"]) void qc.invalidateQueries({ queryKey: [k] });
  };
  const live = useMutation({
    mutationFn: () => api.post<Scan>(`/api/scans${label ? `?label=${encodeURIComponent(label)}` : ""}`),
    onSuccess: (s) => { setInfo(`Collecte #${s.id} démarrée : suivez son avancement dans l'historique des scans.`); refresh(); },
  });
  const imp = useMutation({
    mutationFn: (f: File) => {
      const fd = new FormData();
      fd.append("file", f);
      if (label) fd.append("label", label);
      return api.post<Scan>("/api/scans/import", fd);
    },
    onSuccess: (s) => { setInfo(`Snapshot importé et analysé (scan #${s.id}, domaine ${s.domain ?? "?"}, score ${s.score ?? "—"}).`); refresh(); },
  });

  if (!can(user?.role, "scan.run")) {
    return <Notice>Votre rôle ne permet pas de lancer un audit (rôle Auditeur minimum).</Notice>;
  }
  const psOk = status.data?.available;

  return (
    <div className="space-y-3">
      <div className={compact ? "flex flex-wrap items-end gap-2" : "grid gap-3 md:grid-cols-[1fr_auto_auto] md:items-end"}>
        <label className="block min-w-56 flex-1">
          <span className="label">Libellé (optionnel)</span>
          <input className="input" value={label} maxLength={200} onChange={(e) => setLabel(e.target.value)} placeholder="ex. Audit trimestriel T4" />
        </label>
        <Button variant="primary" onClick={() => live.mutate()} loading={live.isPending} disabled={!psOk}
          title={psOk ? "Collecte en lecture seule via PowerShell" : "Moteur PowerShell indisponible sur ce serveur"}>
          <Play className="size-4" /> Collecte live
        </Button>
        <Button onClick={() => fileRef.current?.click()} loading={imp.isPending}>
          <Upload className="size-4" /> Importer un snapshot
        </Button>
        <input ref={fileRef} type="file" accept=".json,.gz,application/json,application/gzip" className="hidden"
          onChange={(e) => { const f = e.target.files?.[0]; if (f) imp.mutate(f); e.target.value = ""; }} />
      </div>
      {status.data && !psOk && (
        <Notice tone="warn">
          Collecte live indisponible : {status.data.message ?? "moteur PowerShell absent."} Exécutez sur un poste membre du domaine :
          <code className="mono mt-1 block rounded bg-black/30 px-2 py-1">
            .\collector\Invoke-ADSentinelCollector.ps1 -OutputPath .\snapshot.json
          </code>
          puis importez le fichier produit.
        </Notice>
      )}
      <ErrorBox error={live.error || imp.error} />
      {info && <Notice tone="ok">{info}</Notice>}
    </div>
  );
}
