import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ApiError } from "./api/client";
import Layout from "./components/Layout";
import { Loading } from "./components/ui";
import { AuthProvider, useAuth } from "./lib/auth";
import Assessment from "./pages/Assessment";
import Dashboard from "./pages/Dashboard";
import Discovery from "./pages/Discovery";
import FindingDetail from "./pages/FindingDetail";
import History from "./pages/History";
import Login from "./pages/Login";
import Objects from "./pages/Objects";
import PlanDetail from "./pages/PlanDetail";
import PowerShell from "./pages/PowerShell";
import Remediation from "./pages/Remediation";
import Reports from "./pages/Reports";
import SettingsPage from "./pages/Settings";
import Vulnerabilities from "./pages/Vulnerabilities";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: (n, err) => !(err instanceof ApiError && err.status < 500) && n < 2,
    },
  },
});

function Protected({ children }: { children: ReactNode }) {
  const { user, ready } = useAuth();
  if (!ready) return <Loading />;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function LoginGate() {
  const { ready } = useAuth();
  return ready ? <Login /> : <Loading />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginGate />} />
            <Route element={<Protected><Layout /></Protected>}>
              <Route index element={<Dashboard />} />
              <Route path="discovery" element={<Discovery />} />
              <Route path="assessment" element={<Assessment />} />
              <Route path="vulnerabilities" element={<Vulnerabilities />} />
              <Route path="vulnerabilities/:id" element={<FindingDetail />} />
              <Route path="objects" element={<Objects />} />
              <Route path="remediation" element={<Remediation />} />
              <Route path="remediation/plans/:id" element={<PlanDetail />} />
              <Route path="powershell" element={<PowerShell />} />
              <Route path="reports" element={<Reports />} />
              <Route path="history" element={<History />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  </StrictMode>,
);
