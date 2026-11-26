import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { MotionConfig } from "framer-motion";
import { session } from "./lib/api.js";
import { useRoute } from "./lib/router.js";
import { AppProvider } from "./state/AppState.jsx";
import Login from "./pages/Login.jsx";
import Shell from "./components/Shell.jsx";
import IncidentDrawer from "./components/IncidentDrawer.jsx";
import Toasts from "./components/Toasts.jsx";
import { Spinner } from "./components/ui.jsx";

// One page per feature, each loaded on demand.
const PAGES = {
  status: lazy(() => import("./pages/Status.jsx")),
  incidents: lazy(() => import("./pages/Incidents.jsx")),
  file: lazy(() => import("./pages/FileScan.jsx")),
  link: lazy(() => import("./pages/LinkCheck.jsx")),
  processes: lazy(() => import("./pages/Processes.jsx")),
  network: lazy(() => import("./pages/NetworkMap.jsx")),
  response: lazy(() => import("./pages/Response.jsx")),
  method: lazy(() => import("./pages/Method.jsx")),
};

function Authed({ email, onLogout }) {
  const route = useRoute();
  const Page = PAGES[route.page] || PAGES.status;
  return (
    <AppProvider email={email} onLogout={onLogout}>
      <Shell route={route}>
        <Suspense fallback={<p className="py-24 text-center font-mono text-mute"><Spinner /> loading section</p>}>
          <Page route={route} />
        </Suspense>
      </Shell>
      <IncidentDrawer />
      <Toasts />
    </AppProvider>
  );
}

export default function App() {
  const [email, setEmail] = useState(() => (session.token ? session.email || "user" : null));

  const logout = useCallback(() => {
    session.clear();
    setEmail(null);
    window.location.hash = "";
  }, []);

  useEffect(() => {
    window.addEventListener("sentinel:logout", logout);
    return () => window.removeEventListener("sentinel:logout", logout);
  }, [logout]);

  // reducedMotion="user": everything calms down for people who asked their OS for less motion.
  return (
    <MotionConfig reducedMotion="user">
      {!email ? <Login onLogin={setEmail} /> : <Authed email={email} onLogout={logout} />}
    </MotionConfig>
  );
}
