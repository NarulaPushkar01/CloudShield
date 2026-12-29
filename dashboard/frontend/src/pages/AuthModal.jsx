import React, { useState } from "react";
import { Shield, ArrowRight, UserPlus, LogIn, Key, User, Check, AlertCircle, ArrowLeft } from "lucide-react";
import { post, setCsrf, errorText } from "../api/client";
import { ErrorBox, Field } from "../components/Common";

export default function AuthModal({ initialMode = "login", onLogin, onClose }) {
  const [mode, setMode] = useState(initialMode); // "login" | "signup"

  // Login form state
  const [username, setUser] = useState("");
  const [password, setPass] = useState("");
  const [otp, setOtp] = useState("");

  // Signup form state
  const [newUsername, setNewUser] = useState("");
  const [newPassword, setNewPass] = useState("");
  const [confirmPassword, setConfirmPass] = useState("");
  const [role, setRole] = useState("analyst");
  const [tenant, setTenant] = useState("local");

  const [error, setError] = useState("");
  const [successMsg, setSuccessMsg] = useState("");
  const [busy, setBusy] = useState(false);

  // Handle Login submission
  async function handleLogin(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setSuccessMsg("");
    try {
      const u = await post("/auth/login", {
        username: username.trim(),
        password,
        otp: otp.trim(),
      });
      setCsrf(u.csrf);
      setPass("");
      onLogin(u);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  // Handle Signup submission
  async function handleSignup(e) {
    e.preventDefault();
    setBusy(true);
    setError("");
    setSuccessMsg("");

    if (newPassword.length < 8) {
      setError("Password must be at least 8 characters long.");
      setBusy(false);
      return;
    }

    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      setBusy(false);
      return;
    }

    try {
      const u = await post("/auth/register", {
        username: newUsername.trim(),
        password: newPassword,
        tenant: tenant.trim() || "local",
        role,
      });
      setCsrf(u.csrf);
      setNewPass("");
      setConfirmPass("");
      setSuccessMsg("Account created successfully! Signing in…");
      setTimeout(() => {
        onLogin(u);
      }, 500);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  // Quick fill helper for presentation/demo
  function fillDemoAccount() {
    setUser("pushkar");
    setPass("CloudShield2026!");
    setError("");
  }

  return (
    <div className="auth-overlay">
      <div className="auth-card">
        <button className="auth-back-btn" onClick={onClose} title="Back to Landing Page">
          <ArrowLeft size={16} /> Back to Overview
        </button>

        <div className="auth-brand-header">
          <div className="brand-icon-wrapper small">
            <Shield size={22} />
          </div>
          <span className="eyebrow">CLOUDSHIELD SECURITY OPERATIONS</span>
        </div>

        {/* Tab Toggle */}
        <div className="auth-tabs">
          <button
            type="button"
            className={`auth-tab ${mode === "login" ? "active" : ""}`}
            onClick={() => {
              setMode("login");
              setError("");
              setSuccessMsg("");
            }}
          >
            <LogIn size={15} /> Sign In
          </button>
          <button
            type="button"
            className={`auth-tab ${mode === "signup" ? "active" : ""}`}
            onClick={() => {
              setMode("signup");
              setError("");
              setSuccessMsg("");
            }}
          >
            <UserPlus size={15} /> Create Account
          </button>
        </div>

        <ErrorBox message={error} />
        {successMsg && <div className="notice success-notice">{successMsg}</div>}

        {mode === "login" ? (
          /* Sign In Form */
          <form onSubmit={handleLogin} className="auth-form">
            <h2>Welcome back</h2>
            <p className="meta">Access your tenant security operations center.</p>

            <Field label="Username">
              <input
                autoComplete="username"
                required
                placeholder="e.g. pushkar"
                value={username}
                onChange={(e) => setUser(e.target.value)}
              />
            </Field>

            <Field label="Password">
              <input
                type="password"
                autoComplete="current-password"
                required
                placeholder="Enter password"
                value={password}
                onChange={(e) => setPass(e.target.value)}
              />
            </Field>

            <Field label="Authenticator or recovery code (optional)">
              <input
                autoComplete="one-time-code"
                placeholder="Leave blank if 2FA is not configured"
                value={otp}
                onChange={(e) => setOtp(e.target.value)}
              />
            </Field>

            <button className="primary auth-submit-btn" disabled={busy}>
              {busy ? "Authenticating…" : "Sign In to Command Center"}
            </button>

            <div className="auth-footer-helpers">
              <button
                type="button"
                className="helper-link-btn"
                onClick={fillDemoAccount}
              >
                Use local administrator (pushkar)
              </button>

              <p className="auth-switch-text">
                Don't have an account?{" "}
                <button
                  type="button"
                  className="inline-toggle"
                  onClick={() => {
                    setMode("signup");
                    setError("");
                  }}
                >
                  Create one now &rarr;
                </button>
              </p>
            </div>
          </form>
        ) : (
          /* Sign Up Form */
          <form onSubmit={handleSignup} className="auth-form">
            <h2>Create SOC Account</h2>
            <p className="meta">Register an analyst or auditor identity in your workspace.</p>

            <Field label="Username">
              <input
                required
                pattern="[a-zA-Z0-9_.-]+"
                minLength={3}
                maxLength={50}
                placeholder="Choose username (e.g. analyst_john)"
                value={newUsername}
                onChange={(e) => setNewUser(e.target.value)}
              />
            </Field>

            <div className="form-row">
              <Field label="Password (min 8 chars)">
                <input
                  type="password"
                  required
                  minLength={8}
                  placeholder="Min. 8 characters"
                  value={newPassword}
                  onChange={(e) => setNewPass(e.target.value)}
                />
              </Field>

              <Field label="Confirm Password">
                <input
                  type="password"
                  required
                  minLength={8}
                  placeholder="Re-enter password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPass(e.target.value)}
                />
              </Field>
            </div>

            <div className="form-row">
              <Field label="Assigned Role">
                <select value={role} onChange={(e) => setRole(e.target.value)}>
                  <option value="analyst">SOC Analyst (Triage, Cases, SOAR Request)</option>
                  <option value="viewer">Auditor / Viewer (Read-only Compliance)</option>
                </select>
              </Field>

              <Field label="Tenant Workspace">
                <input
                  required
                  value={tenant}
                  onChange={(e) => setTenant(e.target.value)}
                  placeholder="local"
                />
              </Field>
            </div>

            <button className="primary auth-submit-btn" disabled={busy}>
              {busy ? "Creating Account…" : "Create Account & Sign In"}
            </button>

            <p className="auth-switch-text">
              Already have an account?{" "}
              <button
                type="button"
                className="inline-toggle"
                onClick={() => {
                  setMode("login");
                  setError("");
                }}
              >
                Sign In &rarr;
              </button>
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
