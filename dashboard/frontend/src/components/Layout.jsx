import React, { useState, useEffect } from "react";
import { NavLink, Outlet, useNavigate, useLocation } from "react-router-dom";
import { Shield, Menu, Sun, Moon, LogOut } from "lucide-react";
import { useSession, useResource, Timezone, Time } from "./Common";
import { errorText } from "../api/client";
import ErrorBoundary from "./ErrorBoundary";
export default function Layout() {
  const { user, logout } = useSession();
  const [logoutError, setLogoutError] = useState("");
  const [signingOut, setSigningOut] = useState(false);
  const signOut = async () => {
    setSigningOut(true);
    setLogoutError("");
    try {
      await logout();
    } catch (e) {
      setLogoutError(errorText(e));
    } finally {
      setSigningOut(false);
    }
  };
  const nav = useNavigate();
  const location = useLocation();
  const [menu, setMenu] = useState(false),
    [query, setQuery] = useState(""),
    [zone, setZone] = useState(
      localStorage.getItem("cloudshield_zone") || "UTC",
    ),
    [theme, setTheme] = useState(
      localStorage.getItem("cloudshield_theme") || "dark",
    );
  const health = useResource("/health", {}, 30000);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("cloudshield_theme", theme);
  }, [theme]);
  useEffect(() => {
    localStorage.setItem("cloudshield_zone", zone);
  }, [zone]);
  useEffect(() => {
    setMenu(false);
    document.querySelector("main")?.scrollTo(0, 0);
  }, [location.pathname]);
  const links = [
    ["/", "Command Center"],
    ...(health.data?.mode === "demo" ? [["/demo", "Presentation walkthrough"]] : []),
    ["/alerts", "Incidents & Cases"],
    ["/logs", "Security Log Search"],
    ["/topology", "Asset Topology"],
    ["/blast-radius", "Blast Radius Simulation"],
    ["/mitre", "Detection Rule Coverage"],
    ["/environments", "Cloud Environments"],
    ["/actions", "Response Actions"],
    ["/endpoints", "VM Endpoints"],
    ["/validation", "Purple Team Validation"],["/attack-chains", "Attack Chains"],["/soar", "SOAR Playbooks"],
    ["/sources", "Cloud Log Sources"],
    ["/rules", "Detection Rules"],
    ["/correlations", "Correlations & Exceptions"],
    ...(user.role === "admin" ? [["/audit", "Audit History"]] : []),
  ];
  return (
    <Timezone.Provider value={zone}>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <div className="app-shell">
        <aside className={menu ? "open" : ""}>
          <div className="brand">
            <Shield size={28} />
            <div>
              CloudShield<small>SECURITY OPERATIONS</small>
            </div>
          </div>
          <nav aria-label="Main navigation">
            {links.map(([to, label]) => (
              <NavLink key={to} to={to} end={to === "/"}>
                {label}
              </NavLink>
            ))}
          </nav>
          <div className="sidebar-footer">
            <strong>{user.tenant}</strong>
            <span>
              {user.username} · {user.role}
            </span>
            <button disabled={signingOut} onClick={signOut}>
              <LogOut size={14} /> {signingOut ? "Signing out…" : "Sign out"}
            </button>
            {logoutError && <p role="alert">{logoutError}</p>}
          </div>
        </aside>
        <div className="workspace">
          <header className="topbar">
            <button
              className="menu-button"
              aria-label="Toggle navigation"
              aria-expanded={menu}
              onClick={() => setMenu(!menu)}
            >
              <Menu />
            </button>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                nav("/logs?q=" + encodeURIComponent(query || "*"));
              }}
            >
              <input
                aria-label="Search security logs"
                placeholder="Search logs, IPs or users…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <button>Search</button>
            </form>
            <label className="timezone-label">
              Time zone
              <select value={zone} onChange={(e) => setZone(e.target.value)}>
                <option value="UTC">UTC</option>
                <option value="local">Local</option>
              </select>
            </label>
            <button
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            >
              {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
            </button>
          </header>
          <div className="servicebar" role="status">
            {health.error ? (
              "Health unavailable"
            ) : health.data ? (
              <>
                <strong>{health.data.mode.toUpperCase()}</strong>
                <span>
                  Elasticsearch:{" "}
                  {health.data.elasticsearch.replaceAll("_", " ")}
                </span>
                <span>Job worker: {health.data.worker}</span>
                <span>
                  Checked <Time value={health.data.checked_at} />
                </span>
                {health.data.mode === "live" && (
                  <span>
                    Detection import:{" "}
                    <Time value={health.data.last_alert_sync?.timestamp} />
                  </span>
                )}
              </>
            ) : (
              "Checking services…"
            )}
          </div>
          {health.data?.mode === "demo" && (
            <div className="demo-banner">
              Demo workspace · Sample telemetry and simulated response actions ·
              No AWS changes · <NavLink to="/demo">Start the walkthrough →</NavLink>
            </div>
          )}
          <main id="main" tabIndex={-1}>
            <ErrorBoundary key={location.pathname}>
              <Outlet />
            </ErrorBoundary>
          </main>
        </div>
      </div>
    </Timezone.Provider>
  );
}
