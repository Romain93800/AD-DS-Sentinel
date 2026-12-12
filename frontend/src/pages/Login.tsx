import { Activity } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Navigate } from "react-router-dom";
import { api } from "../api/client";
import type { User } from "../api/types";
import { Button, ErrorBox, Field, Notice } from "../components/ui";
import { useAuth } from "../lib/auth";

export default function Login() {
  const { user, setupRequired, login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (setupRequired && password !== confirm) {
      setError(new Error("Les mots de passe ne correspondent pas"));
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<{ token: string; user: User }>(setupRequired ? "/api/auth/setup" : "/api/auth/login", { username, password });
      login(res.token, res.user);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-full place-items-center bg-[radial-gradient(ellipse_at_top,rgba(14,165,233,0.12),transparent_60%)] p-6">
      <form onSubmit={submit} className="card w-full max-w-sm space-y-4 p-7">
        <div className="mb-2 flex items-center gap-3">
          <div className="grid size-10 place-items-center rounded-lg bg-gradient-to-br from-sky-500 to-indigo-600">
            <Activity className="size-5 text-white" />
          </div>
          <div>
            <h1 className="text-lg font-semibold">AD Sentinel</h1>
            <p className="text-xs text-ink-400">{setupRequired ? "Initialisation — compte administrateur" : "Connexion"}</p>
          </div>
        </div>
        {setupRequired && (
          <Notice>Aucun compte n'existe encore. Créez le premier administrateur de la plateforme (compte applicatif, distinct des comptes AD).</Notice>
        )}
        <Field label="Identifiant">
          <input className="input" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required minLength={3} />
        </Field>
        <Field label="Mot de passe" hint={setupRequired ? "12 caractères minimum, 3 classes de caractères." : undefined}>
          <input className="input" type="password" autoComplete={setupRequired ? "new-password" : "current-password"}
            value={password} onChange={(e) => setPassword(e.target.value)} required />
        </Field>
        {setupRequired && (
          <Field label="Confirmation">
            <input className="input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
          </Field>
        )}
        <ErrorBox error={error} />
        <Button type="submit" variant="primary" className="w-full" loading={busy}>
          {setupRequired ? "Créer l'administrateur" : "Se connecter"}
        </Button>
      </form>
    </div>
  );
}
