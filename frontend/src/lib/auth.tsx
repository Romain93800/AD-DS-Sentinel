import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, auth } from "../api/client";
import type { User } from "../api/types";

interface AuthState {
  user: User | null;
  ready: boolean;
  setupRequired: boolean;
  login: (token: string, user: User) => void;
  logout: () => void;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const [setupRequired, setSetupRequired] = useState(false);

  useEffect(() => {
    (async () => {
      try {
        const st = await api.get<{ setup_required: boolean }>("/api/auth/status");
        setSetupRequired(st.setup_required);
        if (auth.token) setUser(await api.get<User>("/api/auth/me"));
      } catch {
        auth.clear();
      } finally {
        setReady(true);
      }
    })();
  }, []);

  const login = useCallback((token: string, u: User) => {
    auth.set(token);
    setUser(u);
    setSetupRequired(false);
  }, []);
  const logout = useCallback(() => {
    auth.clear();
    setUser(null);
  }, []);

  return <Ctx.Provider value={{ user, ready, setupRequired, login, logout }}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const c = useContext(Ctx);
  if (!c) throw new Error("AuthProvider manquant");
  return c;
}
