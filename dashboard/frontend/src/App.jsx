import React, { useState, useEffect, Suspense, lazy } from "react";
import { BrowserRouter, Routes, Route, Link } from "react-router-dom";
import Layout from "./components/Layout";
import { Session, Field, ErrorBox } from "./components/Common";
import { get, post, setCsrf, errorText } from "./api/client";
import { Sources, Rules, Correlations, Audit } from "./pages/OperationsPages";
import { AttackChains,SoarPolicies,Validation } from "./pages/CloudShieldPages";
import { Endpoints,EndpointDetail } from "./pages/Endpoints";
import LandingPage from "./pages/LandingPage";
import AuthModal from "./pages/AuthModal";
const pages = () => import("./pages/ConsolePages");
const names = [
  "Overview",
  "Alerts",
  "AlertDetail",
  "Logs",
  "Topology",
  "BlastRadius",
  "MitreHeatmap",
  "Environments",
  "Actions",
];
const components = Object.fromEntries(
  names.map((n) => [n, lazy(() => pages().then((m) => ({ default: m[n] })))]),
);
const Walkthrough = lazy(() => import("./pages/Walkthrough"));
function Login({ onLogin }) {
  const [username, setUser] = useState(""),
    [password, setPass] = useState(""),
    [otp,setOtp] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <div className="login">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            const u = await post("/auth/login", { username, password, otp });
            setCsrf(u.csrf);
            setPass("");
            onLogin(u);
          } catch (e) {
            setError(errorText(e));
          } finally {
            setBusy(false);
          }
        }}
      >
        <div className="eyebrow">CLOUDSHIELD</div>
        <h1>Security operations</h1>
        <p>Sign in to your workspace</p>
        <ErrorBox message={error} />
        <Field label="Username">
          <input
            autoComplete="username"
            required
            value={username}
            onChange={(e) => setUser(e.target.value)}
          />
        </Field>
        <Field label="Password">
          <input
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPass(e.target.value)}
          />
        </Field>
        <Field label="Authenticator or recovery code (if enabled)"><input autoComplete="one-time-code" value={otp} onChange={e=>setOtp(e.target.value)} /></Field>
        <button className="primary" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <p className="meta">
          Use the account created by your local administrator.
        </p>
      </form>
    </div>
  );
}
export default function App() {
  const [user, setUser] = useState(null),
    [loading, setLoading] = useState(true),
    [authModal, setAuthModal] = useState(null);
  useEffect(() => {
    get("/auth/me")
      .then((u) => {
        setCsrf(u.csrf);
        setUser(u);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
    const expired = () => {
      setUser(null);
      setCsrf("");
    };
    window.addEventListener("session-expired", expired);
    return () => window.removeEventListener("session-expired", expired);
  }, []);
  if (loading)
    return (
      <div className="login" role="status">
        Connecting…
      </div>
    );
  if (!user) {
    return (
      <BrowserRouter>
        <LandingPage
          user={null}
          onOpenAuth={(mode) => setAuthModal(mode || "login")}
          onEnterApp={() => setAuthModal("login")}
        />
        {authModal && (
          <AuthModal
            initialMode={authModal}
            onLogin={(u) => {
              setUser(u);
              setAuthModal(null);
            }}
            onClose={() => setAuthModal(null)}
          />
        )}
      </BrowserRouter>
    );
  }
  const logout = async () => {
    await post("/auth/logout", {});
    setUser(null);
    setCsrf("");
  };
  const routes = [
    ["welcome", () => <LandingPage user={user} onEnterApp={() => window.location.href = "/"} onOpenAuth={() => {}} />],
    ["validation",Validation],["attack-chains",AttackChains],["soar",SoarPolicies],["endpoints",Endpoints],["endpoints/:id",EndpointDetail],
    ["sources", Sources],
    ["rules", Rules],
    ["correlations", Correlations],
    ["audit", Audit],
    ["demo", Walkthrough],
    ["", components.Overview],
    ["alerts", components.Alerts],
    ["alerts/:alertId", components.AlertDetail],
    ["logs", components.Logs],
    ["topology", components.Topology],
    ["blast-radius", components.BlastRadius],
    ["mitre", components.MitreHeatmap],
    ["environments", components.Environments],
    ["actions", components.Actions],
  ];
  return (
    <Session.Provider value={{ user, logout }}>
      <BrowserRouter>
        <Suspense
          fallback={
            <p className="page" role="status">
              Loading page…
            </p>
          }
        >
          <Routes>
            <Route element={<Layout />}>
              {routes.map(([path, C]) =>
                path ? (
                  <Route key={path} path={path} element={<C />} />
                ) : (
                  <Route key="home" index element={<C />} />
                ),
              )}
              <Route
                path="*"
                element={
                  <section className="page">
                    <h1>Page not found</h1>
                    <p>This route does not exist.</p>
                    <Link to="/">Return to Command Center</Link>
                  </section>
                }
              />
            </Route>
          </Routes>
        </Suspense>
      </BrowserRouter>
    </Session.Provider>
  );
}
