# CloudShield

**A hybrid SIEM and SOAR platform that collects security logs from Windows VMs, Linux VMs, and AWS, correlates multi-step attacks in real time, maps potential blast radius, and automates response workflows.**

---

## What CloudShield Does

Modern systems generate security logs in completely different formats—Linux writes journald/syslog messages, Windows writes XML Event Logs, and AWS writes CloudTrail and VPC Flow records. Checking them separately makes it easy to miss real attacks and creates constant alert fatigue.

CloudShield brings everything into one place:

1. **Collects & Standardizes Logs:** Lightweight Python agents on Windows and Linux VMs (plus an AWS S3 log collector) normalize every event into the **Elastic Common Schema (ECS)** so all logs share consistent fields like `source.ip`, `user.name`, `event.action`, and `event.outcome`.
2. **Handles Offline Drops Safely:** Each endpoint agent keeps a local SQLite spool and cursor, so logs are retained and automatically replayed if the network disconnects.
3. **Detects Threats & Multi-Step Attacks:** Events stream through **Apache Kafka** to a detection worker that evaluates **15 YAML threshold rules** and **3 ordered attack chains** tracked with **Redis** sliding time windows—reducing noise by catching real sequences (such as *failed login → successful login → privilege escalation*).
4. **Maps Attack Blast Radius:** Using **NetworkX** and **ReactFlow**, analysts can see which upstream and downstream assets connect to a compromised host, with an optional **Google Gemini** narrative summarizing the potential impact in plain English.
5. **Supports Automated & Approved Response (SOAR):** Policy-scoped AWS adapters can isolate hosts, update WAF IP sets, and revoke older IAM role sessions, with full action tracking and approval controls inside the console.
6. **Provides Full Investigation & Auditability:** Alerts link directly to raw evidence, searchable **Elasticsearch** logs, a **MITRE ATT&CK** coverage matrix, role-based access control, and an audit log.

---

## How It Works

```text
  Linux VMs (journald / syslog) ─┐
  Windows VMs (Event Viewer)    ─┼──► endpoint_agent.py ──┐
  AWS (CloudTrail / VPC Flow)   ─┘    (SQLite spool)      ▼
                                                  FastAPI Gateway
                                                  (Auth + ECS Norm.)
                                                          │
                                                          ▼
                                                 Apache Kafka (KRaft)
                                                          │
                          ┌───────────────────────────────┼───────────────────────────────┐
                          ▼                               ▼                               ▼
                  Detection Worker                Elasticsearch 8.19               SOAR Listener
             (15 YAML Rules + 3 Redis             (Searchable Logs)            (AWS Policy Actions:
              Ordered Attack Chains)                                           Isolate / WAF / IAM)
                          │                               │                               │
                          └───────────────────────────────┼───────────────────────────────┘
                                                          ▼
                                               React 18 SOC Console
                                 (Alerts · Logs · Endpoints · MITRE ATT&CK Matrix
                                  · Topology & Blast Radius · Gemini AI Narrative)
```

---

## Key Features

- **Per-Endpoint Enrollment & Monitoring:** Enroll Windows and Linux machines individually with scoped bearer tokens, heartbeat status, and isolated per-endpoint logs and alerts.
- **Unified ECS Normalization & Deduplication:** Converts diverse OS and cloud events into a common schema and protects against duplicate replay.
- **Durable Event Pipeline:** SQLite ingress outbox, Apache Kafka message bus, retryable Elasticsearch indexing, and SQLite storage for enrollment, evidence, rules, and jobs.
- **MITRE ATT&CK Coverage & Rule Authoring:** Built-in detection catalog mapped to MITRE ATT&CK tactics and techniques, with rule versioning, testing, and custom rule creation.
- **Ordered Attack Chains (Redis):** Tracks multi-stage adversary behavior across time windows (300s–600s) grouped by user or entity.
- **Cloud Inventory & Blast Radius Analysis:** Dual-mode AWS inventory and NetworkX dependency graph traversal with interactive ReactFlow visualization and optional Gemini AI impact explanations.
- **Purple Team Validation:** Record authorized lab tool observations (such as Caldera or Atomic Red Team) and verify whether matching alerts fired.
- **Policy-Scoped SOAR:** Supports dry-run simulation by default and opt-in live AWS host isolation, WAF IP blocking, and IAM session revocation behind explicit deployment flags.

---

## Detection Rules & Attack Chains

### Threshold Detection Rules (`detection/rules/`)

| Rule ID | Severity | MITRE Tactic | Technique | Description |
| :--- | :--- | :--- | :--- | :--- |
| `RULE-AWS-001` | HIGH | Credential Access | `T1110.001` | Multiple failed AWS console logins |
| `RULE-AWS-002` | CRITICAL | Privilege Escalation | `T1078.004` | IAM Administrator policy attached to user |
| `RULE-S3-001` | CRITICAL | Exfiltration | `T1567.002` | Large successful read from sensitive S3 storage |
| `RULE-NET-001` | HIGH | Initial Access | `T1190` | Anomalous inbound traffic on high-risk port (RDP / Metasploit) |
| `RULE-VM-LINUX` | HIGH | Credential Access | `T1110.001` | Linux repeated failed logins |
| `RULE-VM-LINUX-AUTH-FAIL` | MEDIUM | Credential Access | `T1110` | Linux multiple authentication failures (local / PAM) |
| `RULE-VM-LINUX-PRIV-FAIL` | HIGH | Credential Access | `T1078.003` | Linux failed authentication for privileged account |
| `RULE-VM-LINUX-SUDO-FAIL` | HIGH | Privilege Escalation | `T1548.003` | Linux sudo authentication failure |
| `RULE-VM-LINUX-SU-FAIL` | HIGH | Privilege Escalation | `T1548.003` | Linux unauthorized `su` switch user failure |
| `RULE-VM-LINUX-SUDO-SHELL` | HIGH | Privilege Escalation | `T1548.003` | Linux sudo privilege elevation to interactive shell |
| `RULE-VM-LINUX-USER-ADD` | HIGH | Persistence | `T1136.001` | Linux local user account created |
| `RULE-VM-LINUX-LOG-CLEAR` | CRITICAL | Defense Evasion | `T1070.002` | Linux system audit log cleared or tampered |
| `RULE-VM-WINDOWS` | HIGH | Credential Access | `T1110.001` | Windows repeated failed logins (Event 4625) |
| `RULE-WIN-001` | HIGH | Persistence | `T1136.001` | Windows user account created (Event 4720) |
| `RULE-WIN-002` | HIGH | Lateral Movement | `T1550.002` | Explicit credential logon investigation signal |

### Ordered Attack Chains (`detection/sequences/vm_attack_chains.yml`)

| Chain ID | Severity | Window | Sequence |
| :--- | :--- | :--- | :--- |
| `CHAIN-LINUX-LOGIN-SUDO` | HIGH | 300s | Failed SSH login → Successful SSH login → `sudo` command (`T1548.003`) |
| `CHAIN-WINDOWS-LOGIN-PROCESS` | HIGH | 300s | Failed logon → Successful logon → Process creation (`T1059`) |
| `CHAIN-AWS-PRIVILEGE-LOGGING` | CRITICAL | 600s | `AttachUserPolicy` → `StopLogging` (`T1685.002`) |

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Endpoint Agents** | Python 3, SQLite (offline spool & cursors), Linux journald/syslog, Windows Event Log |
| **Message Bus** | Apache Kafka 3.9.1 (KRaft mode) |
| **State & Correlation** | Redis 7.4.2 (AOF persistence), YAML rule & chain engine |
| **Search & Storage** | Elasticsearch 8.19.3, SQLite |
| **Backend API** | Python, FastAPI, Uvicorn, Pydantic, NetworkX, Boto3, Cryptography |
| **Frontend Console** | React 18, Vite, ReactFlow, Recharts, Axios, Lucide React |
| **Optional AI** | Google Gemini API (bounded graph context only—never sends raw logs or credentials) |
| **Orchestration** | Docker & Docker Compose |

---

## Project Structure

```text
CloudShield/
├── agents/                        # Cross-platform Windows & Linux endpoint agent
├── collector/                     # AWS S3 collector, ECS normalizer & asset inventory
├── detection/
│   ├── rules/                     # 15 YAML detection rules mapped to MITRE ATT&CK
│   └── sequences/                 # 3 ordered multi-step attack chains
├── response/                      # NetworkX blast radius analyzer & SOAR adapters
├── dashboard/
│   ├── api/                       # FastAPI backend service & routes
│   └── frontend/                  # React 18 + Vite SOC web console
├── scripts/                       # Pipeline workers, Elasticsearch setup & admin tools
├── shared/                        # Shared schemas, config & sample data
├── tests/                         # Backend & integration test suite
├── docs/                          # Setup, operations, API routes & project report
├── demonstration_attacks/         # Step-by-step Linux & Windows lab demo commands
├── presentations/                 # Slide decks, study guide PDF & generator scripts
├── docker-compose.cloudshield.yml # Full stack (Kafka, Redis, ES, API, workers, UI)
├── start-cloudshield.ps1          # Windows PowerShell launcher
└── .env.example                   # Environment variable template
```

---

## Quick Start

### Prerequisites
- Docker Desktop (running)
- Python 3.10+ on any Windows or Linux VM you want to monitor

### 1. Clone and configure
```bash
git clone https://github.com/NarulaPushkar01/CloudShield.git
cd CloudShield
cp .env.example .env
```

Optional environment variables in `.env`:
- `GEMINI_API_KEY` and `GEMINI_MODEL` — enables AI-generated impact narratives in Blast Radius.
- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION` — enables live AWS inventory scanning and opt-in SOAR adapters.
- `CLOUDSHIELD_ALLOW_LIVE_ACTIONS` and `CLOUDSHIELD_ALLOW_AUTORESPONSE` — default to `false` (safe simulation mode).

### 2. Start the stack

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File .\start-cloudshield.ps1 -BindIP 127.0.0.1 -Port 3001
```
*(To let VMs on a host-only VMware/VirtualBox network send logs, pass your host adapter IP as `-BindIP`, e.g. `192.168.153.1`.)*

**Linux / macOS / Direct Docker Compose:**
```bash
docker compose -f docker-compose.cloudshield.yml up -d --build
```

Kafka, Redis, and Elasticsearch stay internal to the Docker network and are not exposed to the host LAN.

### 3. Create your first admin user
```bash
docker compose -f docker-compose.cloudshield.yml exec dashboard-api \
  python scripts/manage_user.py <username> --tenant local --role admin
```

Open **`http://127.0.0.1:3001`** (or the bind IP and port you chose) and sign in.

### 4. Enroll a Windows or Linux VM
1. Go to **Endpoints** in the console and add your machine (name, hostname, OS, IP address).
2. Copy the one-time enrollment token into `agent.token` on the VM.
3. Configure `config.json` (see `agents/config.example.json`) pointing `server` to your host IP and port.
4. Run the agent:
   ```bash
   python endpoint_agent.py config.json
   ```
   *(On Linux, run with `sudo` or journal-read permissions; on Windows, run with Event Log Readers permissions.)*

Full setup details for multi-VM labs and AWS S3 log collection are in [docs/VM_LAB.md](docs/VM_LAB.md) and [docs/SCOPE_ALIGNMENT.md](docs/SCOPE_ALIGNMENT.md).

---

## Running Tests & Lab Demos

**Backend tests:**
```bash
python -m pytest tests/ -v
```

**Frontend tests:**
```bash
cd dashboard/frontend
npm install
npm test
```

**Live Attack Demonstrations:**
See [demonstration_attacks/00_DEMO_MASTER_GUIDE.txt](demonstration_attacks/00_DEMO_MASTER_GUIDE.txt) for safe lab commands covering SSH brute force, privileged account failures, `sudo` escalation, backdoor account creation, log clearing, and ordered attack chains on both Linux and Windows.

---

## API & Documentation

- **API Route Reference:** [docs/API_ROUTES.md](docs/API_ROUTES.md) (OpenAPI schema in [docs/openapi.json](docs/openapi.json))
- **VM Lab Setup:** [docs/VM_LAB.md](docs/VM_LAB.md)
- **Live Setup & Operations:** [docs/LIVE_SETUP.md](docs/LIVE_SETUP.md) · [docs/OPERATIONS.md](docs/OPERATIONS.md)
- **Architecture & Scope:** [docs/SCOPE_ALIGNMENT.md](docs/SCOPE_ALIGNMENT.md)
- **Project Report:** [docs/PROJECT_REPORT_FINAL.md](docs/PROJECT_REPORT_FINAL.md)
- **Presentations & Study Guide:** [presentations/](presentations/)

---

## Security Notes

- Never commit `.env`, `*.token`, or `*.db` files—all are excluded via `.gitignore`.
- Live SOAR actions stay disabled unless both `CLOUDSHIELD_ALLOW_LIVE_ACTIONS` and `CLOUDSHIELD_ALLOW_AUTORESPONSE` are explicitly enabled along with a scoped policy.
- Gemini narratives send only bounded asset topology context (names and dependency paths), never raw logs or credentials.

---

## Author

**Pushkar Narula** — Department of Computer Science & Engineering, Deenbandhu Chhotu Ram University of Science and Technology (DCRUST), Murthal.
