import React, { useState } from "react";
import {
  Shield,
  Zap,
  Activity,
  Cpu,
  Server,
  Lock,
  Eye,
  Layers,
  Terminal,
  CheckCircle,
  AlertTriangle,
  ArrowRight,
  Users,
  Database,
  Network,
  ChevronRight,
  ExternalLink,
  Code,
  Radio,
  FileText
} from "lucide-react";

export default function LandingPage({ onOpenAuth, user, onEnterApp }) {
  const [activeTab, setActiveTab] = useState("pipeline");

  return (
    <div className="landing-page">
      {/* Top Navigation */}
      <header className="landing-nav">
        <div className="landing-brand">
          <div className="brand-icon-wrapper">
            <Shield className="brand-icon" size={26} />
          </div>
          <div>
            <span className="brand-title">CloudShield</span>
            <span className="brand-tag">SIEM & SOAR v8.0</span>
          </div>
        </div>

        <nav className="nav-links">
          <a href="#features">Features</a>
          <a href="#architecture">Architecture</a>
          <a href="#detection">ATT&CK Matrix</a>
          <a href="#scenarios">Attack Chains</a>
          <a href="#blast-radius">Blast Radius</a>
        </nav>

        <div className="nav-actions">
          <div className="status-indicator">
            <span className="status-dot"></span>
            <span className="status-text">Pipeline Active</span>
          </div>

          {user ? (
            <button className="primary nav-cta" onClick={onEnterApp}>
              Command Center <ArrowRight size={15} />
            </button>
          ) : (
            <>
              <button
                className="nav-btn-secondary"
                onClick={() => onOpenAuth("login")}
              >
                Sign In
              </button>
              <button
                className="primary nav-cta"
                onClick={() => onOpenAuth("signup")}
              >
                Create Account <ArrowRight size={15} />
              </button>
            </>
          )}
        </div>
      </header>

      {/* Hero Section */}
      <section className="hero-section">
        <div className="hero-badge">
          <Radio size={14} className="pulse-icon" />
          <span>AUTONOMOUS CLOUD & HYBRID VM THREAT INTELLIGENCE</span>
        </div>

        <h1 className="hero-title">
          Unified Detection, Attack Chains &{" "}
          <span className="gradient-text">Blast Radius Simulation</span>
        </h1>

        <p className="hero-description">
          Durable, high-throughput security event collection across Linux journald, Windows Event Channels, AWS CloudTrail, and VPC Flow Logs. Correlates multi-stage adversary tradecraft and automates guarded containment.
        </p>

        <div className="hero-cta-group">
          {user ? (
            <button className="primary hero-btn-main" onClick={onEnterApp}>
              <Shield size={18} /> Launch SOC Command Center
            </button>
          ) : (
            <>
              <button
                className="primary hero-btn-main"
                onClick={() => onOpenAuth("login")}
              >
                <Shield size={18} /> Launch Command Center
              </button>
              <button
                className="hero-btn-secondary"
                onClick={() => onOpenAuth("signup")}
              >
                <Users size={18} /> Sign Up as SOC Analyst
              </button>
            </>
          )}
          <a href="#architecture" className="hero-link">
            Explore Architecture <ChevronRight size={16} />
          </a>
        </div>

        {/* Live Metrics Ticker */}
        <div className="hero-metrics-bar">
          <div className="metric-item">
            <strong className="metric-val">100K+ EPS</strong>
            <span className="metric-lbl">Kafka Streaming Ingestion</span>
          </div>
          <div className="metric-divider"></div>
          <div className="metric-item">
            <strong className="metric-val">14 Tactics</strong>
            <span className="metric-lbl">MITRE ATT&CK Matrix</span>
          </div>
          <div className="metric-divider"></div>
          <div className="metric-item">
            <strong className="metric-val">&lt; 5s</strong>
            <span className="metric-lbl">Real-time Detection Latency</span>
          </div>
          <div className="metric-divider"></div>
          <div className="metric-item">
            <strong className="metric-val">Dual-Control</strong>
            <span className="metric-lbl">Guarded SOAR Containment</span>
          </div>
        </div>
      </section>

      {/* Interactive System Architecture */}
      <section id="architecture" className="section-container">
        <div className="section-header">
          <p className="section-eyebrow">DISTRIBUTED ARCHITECTURE</p>
          <h2 className="section-title">End-to-End Security Event Pipeline</h2>
          <p className="section-subtitle">
            From endpoint sensors to Elasticsearch indexing and stateful Redis attack-chain correlation.
          </p>
        </div>

        <div className="architecture-grid">
          <div className="arch-card">
            <div className="arch-step">01 / SOURCES</div>
            <div className="arch-icon-wrap"><Server size={22} /></div>
            <h3>Unified Log Ingestion</h3>
            <p>
              Lightweight Python agents spooling from Linux <code>systemd-journald</code> (SSH failures, sudo elevation) and Windows Security Event Logs (4625, 4688).
            </p>
            <div className="tech-tags">
              <span>journalctl</span>
              <span>WinEvent</span>
              <span>CloudTrail</span>
            </div>
          </div>

          <div className="arch-card">
            <div className="arch-step">02 / BROKER</div>
            <div className="arch-icon-wrap"><Zap size={22} /></div>
            <h3>Kafka Streaming Outbox</h3>
            <p>
              Apache Kafka 3.9 in KRaft mode guarantees durable outbox delivery. Topic-partitioned log buffering isolates burst ingestion from search indexing.
            </p>
            <div className="tech-tags">
              <span>Kafka 3.9</span>
              <span>KRaft</span>
              <span>Durable Spool</span>
            </div>
          </div>

          <div className="arch-card">
            <div className="arch-step">03 / CORRELATION</div>
            <div className="arch-icon-wrap"><Activity size={22} /></div>
            <h3>Detection &amp; Sequences</h3>
            <p>
              Sub-second YAML rule evaluation paired with Redis-backed stateful sequence tracking to detect multi-stage intrusions across 300-second windows.
            </p>
            <div className="tech-tags">
              <span>Redis 7.4</span>
              <span>YAML Rules</span>
              <span>Sequence Engine</span>
            </div>
          </div>

          <div className="arch-card">
            <div className="arch-step">04 / STORAGE &amp; SOC</div>
            <div className="arch-icon-wrap"><Database size={22} /></div>
            <h3>Elasticsearch &amp; React SOC</h3>
            <p>
              Full-text search cluster in Elasticsearch 8.19 coupled with an append-only SQLite WAL case ledger and interactive React 18 Command Center.
            </p>
            <div className="tech-tags">
              <span>Elasticsearch 8.19</span>
              <span>React 18</span>
              <span>SQLite WAL</span>
            </div>
          </div>
        </div>
      </section>

      {/* Core Capabilities */}
      <section id="features" className="section-container bg-subtle">
        <div className="section-header">
          <p className="section-eyebrow">ENTERPRISE CAPABILITIES</p>
          <h2 className="section-title">Built for Modern Security Operations</h2>
          <p className="section-subtitle">
            Combines high-fidelity telemetry, graph analytics, and automated response.
          </p>
        </div>

        <div className="features-grid">
          <div className="feature-item">
            <div className="feature-icon"><Terminal size={24} /></div>
            <h3>Real-Time Endpoint Monitoring</h3>
            <p>
              Collects native systemd journal records and Windows security channels with SQLite client spooling. Survives network disconnections without log loss.
            </p>
          </div>

          <div className="feature-item">
            <div className="feature-icon"><Layers size={24} /></div>
            <h3>Multi-Stage Attack Chains</h3>
            <p>
              Detects complex attack chains like <strong>Brute Force &rarr; Initial Access &rarr; Sudo Elevation</strong> using temporal stateful sequence evaluation.
            </p>
          </div>

          <div className="feature-item">
            <div className="feature-icon"><Network size={24} /></div>
            <h3>Graph-Based Blast Radius</h3>
            <p>
              Directed NetworkX asset graph linking EC2, subnets, RDS databases, S3 buckets, and IAM roles to compute reachability risk scores dynamically.
            </p>
          </div>

          <div className="feature-item">
            <div className="feature-icon"><Lock size={24} /></div>
            <h3>Guarded SOAR Containment</h3>
            <p>
              Automates host isolation, AWS WAF IP blocking, and IAM credential revocation. Enforces dual-control separation-of-duties approval for live remediation.
            </p>
          </div>

          <div className="feature-item">
            <div className="feature-icon"><CheckCircle size={24} /></div>
            <h3>Purple Team Adversary Emulation</h3>
            <p>
              Built-in validation framework comparing Atomic Red Team and MITRE Caldera test hashes against retained alerts to verify SOC detection coverage.
            </p>
          </div>

          <div className="feature-item">
            <div className="feature-icon"><Users size={24} /></div>
            <h3>Role-Based Access Control (RBAC)</h3>
            <p>
              Strict role enforcement separating <strong>Administrator</strong>, <strong>SOC Analyst</strong>, and <strong>Auditor/Viewer</strong> workspaces with tenant isolation.
            </p>
          </div>
        </div>
      </section>

      {/* Live Attack Scenario Highlight */}
      <section id="scenarios" className="section-container">
        <div className="scenario-card-main">
          <div className="scenario-content">
            <div className="scenario-badge">VERIFIED LAB DEMO</div>
            <h2>Simulate Real-World SSH Brute Force &amp; Privilege Escalation</h2>
            <p>
              CloudShield includes real-time telemetry parsers for OpenSSH and Sudo. When an attacker attempts brute-force logins using Hydra or bash scripts, CloudShield matches the 5-failure threshold in 60 seconds and correlates initial compromise with privilege escalation.
            </p>

            <div className="scenario-steps">
              <div className="s-step">
                <span className="s-num">1</span>
                <div>
                  <strong>Credential Access (T1110.001)</strong>
                  <span>5+ failed SSH/SMB login attempts recorded by journald/WinEvents.</span>
                </div>
              </div>
              <div className="s-step">
                <span className="s-num">2</span>
                <div>
                  <strong>Initial Access (T1078)</strong>
                  <span>Valid credential found; accepted password session established.</span>
                </div>
              </div>
              <div className="s-step">
                <span className="s-num">3</span>
                <div>
                  <strong>Privilege Escalation (T1548.003)</strong>
                  <span>Sudo command executed; fires the correlated attack chain.</span>
                </div>
              </div>
            </div>

            <div className="scenario-actions">
              <button
                className="primary"
                onClick={user ? onEnterApp : () => onOpenAuth("login")}
              >
                Inspect Alerts in Dashboard &rarr;
              </button>
            </div>
          </div>

          <div className="scenario-code-preview">
            <div className="code-header">
              <span className="code-dot red"></span>
              <span className="code-dot yellow"></span>
              <span className="code-dot green"></span>
              <span className="code-title">kali@vm: ~/CloudShield</span>
            </div>
            <pre className="code-block">
              <code>{`# 1. Run agent on Linux guest
sudo python3 endpoint_agent.py config.json
{"accepted": 15, "duplicates": 0, "rejected": 0}

# 2. Simulate brute-force attack (Hydra)
hydra -l pushkar -P test_passwords.txt ssh://127.0.0.1 -t 4
[DATA] attacking ssh://127.0.0.1:22/
[ATTEMPT] user: pushkar - password failed (5x)

# 3. Detection Engine Alert Triggered:
🚨 [ALERT FIRED] [HIGH] Linux repeated failed logins
🚨 [ALERT FIRED] [HIGH] Linux failed login followed by access and sudo`}</code>
            </pre>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="landing-footer">
        <div className="footer-top">
          <div className="footer-brand">
            <div className="brand-icon-wrapper small">
              <Shield size={20} />
            </div>
            <span>CloudShield SIEM &amp; SOAR</span>
          </div>
          <p className="footer-tagline">
            Autonomous Detection, Investigation &amp; Containment for Hybrid Cloud Environments.
          </p>
        </div>

        <div className="footer-bottom">
          <span>&copy; {new Date().getFullYear()} CloudShield Security Operations. Built for Academic &amp; SOC Capstone.</span>
          <div className="footer-links">
            <button className="footer-link-btn" onClick={() => onOpenAuth("login")}>Sign In</button>
            <button className="footer-link-btn" onClick={() => onOpenAuth("signup")}>Sign Up</button>
            {user && <button className="footer-link-btn" onClick={onEnterApp}>Command Center</button>}
          </div>
        </div>
      </footer>
    </div>
  );
}
