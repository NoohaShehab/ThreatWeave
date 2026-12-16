import { useEffect } from "react";
import { Navigate, Route, Routes, useNavigate } from "react-router-dom";

import { Layout } from "./components/Layout";
import { AdminRoute, ProtectedRoute } from "./components/ProtectedRoute";
import { Toasts } from "./components/Toasts";
import { DashboardPage } from "./pages/DashboardPage";
import { IncidentDetailsPage } from "./pages/IncidentDetailsPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { InvestigationsPage } from "./pages/InvestigationsPage";
import { LoginPage } from "./pages/LoginPage";
import { ReportPage } from "./pages/ReportPage";
import { TeamPage } from "./pages/TeamPage";
import { connectEventStream, type SseConnection } from "./services/sse";
import { useAlertsStore } from "./stores/alerts";
import { useAuthStore } from "./stores/auth";
import { useIncidentsStore } from "./stores/incidents";
import type { SseEvent } from "./types/api";

function useEventStream(): void {
  const token = useAuthStore((state) => state.token);
  const applyEvent = useAlertsStore((state) => state.applyEvent);
  const applyIncidentEvent = useIncidentsStore((state) => state.applyEvent);
  const fetchPage = useAlertsStore((state) => state.fetchPage);
  const fetchStats = useAlertsStore((state) => state.fetchStats);
  const setStreamStatus = useAlertsStore((state) => state.setStreamStatus);

  useEffect(() => {
    if (!token) {
      setStreamStatus("closed");
      return;
    }
    let connection: SseConnection | null = null;
    connection = connectEventStream({
      getToken: () => useAuthStore.getState().token,
      onEvent: (event: SseEvent) => {
        applyEvent(event);
        applyIncidentEvent(event);
      },
      onStatus: setStreamStatus,
      onReconnect: () => {
        void fetchPage(1);
        void fetchStats();
      },
    });
    return () => connection?.stop();
  }, [token, applyEvent, applyIncidentEvent, fetchPage, fetchStats, setStreamStatus]);
}

export default function App() {
  const hydrate = useAuthStore((state) => state.hydrate);
  const token = useAuthStore((state) => state.token);
  useEventStream();
  const navigate = useNavigate();

  useEffect(() => {
    hydrate();
  }, [hydrate]);

  useEffect(() => {
    if (!token) {
      navigate("/login", { replace: true });
    }
  }, [token, navigate]);

  return (
    <>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          element={
            <ProtectedRoute>
              <Layout />
            </ProtectedRoute>
          }
        >
          <Route index element={<Navigate to="/alerts" replace />} />
          <Route path="/alerts" element={<DashboardPage />} />
          <Route path="/investigations" element={<InvestigationsPage />} />
          <Route path="/investigations/:id" element={<ReportPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route
            path="/incidents/:incidentId"
            element={<IncidentDetailsPage />}
          />
          <Route
            path="/team"
            element={
              <AdminRoute>
                <TeamPage />
              </AdminRoute>
            }
          />
        </Route>
        <Route path="*" element={<Navigate to="/alerts" replace />} />
      </Routes>

      <Toasts />
    </>
  );
}
