# CloudShield presentation edition — start here

This edition gives you a repeatable, authenticated security-operations demonstration. It evaluates sample telemetry through the actual bundled detection rules and connects the results to evidence, cases, topology and an approved response simulation. It does not connect to AWS in demo mode.

## Windows: run alongside your current project

1. Extract the ZIP into a **new folder**. Keep the old project as your backup.
2. Start Docker Desktop. Open PowerShell in the extracted project folder.
3. Run:

```powershell
.\start-demo.ps1 -Port 3001
```

If PowerShell restricts local scripts, use the Docker commands below directly; no execution-policy change is needed.

```powershell
$env:CLOUDSHIELD_PORT='3001'
$env:CLOUDSHIELD_MODE='demo'
$env:CLOUDSHIELD_SECURE_COOKIES='false'
$env:CLOUDSHIELD_ALLOW_LIVE_ACTIONS='false'
$env:CLOUDSHIELD_ALLOWED_ORIGINS='http://localhost:3001,http://127.0.0.1:3001'
docker compose -p cloudshield-presentation up -d --build
```

4. On the first start, create your account:

```powershell
docker compose -p cloudshield-presentation exec dashboard-api python scripts/manage_user.py pushkar --tenant local --role admin
```

Enter and confirm your own password of at least 12 characters. No default credentials are shipped. Only run this again when you intend to reset that account's password.

5. Open **http://localhost:3001/demo**, sign in, then click **Prepare demo investigation**.

The launcher uses a separate Compose project and data volume. Your existing app on port 3000 can stay running. If port 3001 is busy, choose another port with `-Port`.

On macOS/Linux: run `bash start-demo.sh 3001`, then the same account-creation command. Docker images and dependencies require an internet connection on first build.

## A seven-minute presentation

| Time | Show | Explain |
| --- | --- | --- |
| 0:00–0:45 | Presentation walkthrough | CloudShield connects security telemetry, rule matches, assets and response review. This session uses clearly labeled sample data. |
| 0:45–1:30 | Prepare demo investigation | Twelve events are evaluated. Six detections fire. ReadOnlyAccess attachment and a rejected port-443 connection are benign controls and do not fire the two specific rules. |
| 1:30–2:30 | Scenario logs, then the failed-login detection | The failed-login detection references all five matching source events within its threshold window. Expand the event evidence to inspect it. |
| 2:30–3:15 | Case update | Choose Investigating, assign your user, add a note such as “Reviewed the five sample failures and identity context,” then Save investigation. History records your actual application update. |
| 3:15–4:15 | Web-server blast radius | Select the guided link. Discuss dependency paths, critical assets and the explicit reachability formula. This estimates potential reachability, not compromise probability. |
| 4:15–5:30 | Request approval, then Response Actions | Enter a reason, submit host isolation, open its history, enter a review reason and Approve execution. Wait for Simulated. No AWS resource changes occur. |
| 5:30–6:15 | Detection Rule Coverage | Fourteen tactic categories are displayed; six catalog rules have mappings. Catalog mapping does not claim effective detection of every tactic. |
| 6:15–7:00 | Cloud Environments and Command Center | Sample inventory verification and collector simulation are labeled. Explain how a separately configured live deployment uses AWS and Elasticsearch. |

Preparing the walkthrough again is idempotent: it preserves the same detections, notes, statuses and audit events. The initial curated records are labeled separately from the six newly evaluated detections. The resulting workspace contains 24 logs and 11 cases/detections before you create additional records.

## Answers to common questions

**How is risk calculated?** Evaluated detections use the severity baseline: critical 90, high 75, medium 50 and low 25. Manual cases use analyst-entered priorities; curated records use sample priorities. Each investigation explains its score source. Blast radius is separate: `min(100, critical×20 + high×10 + reachable×2)` within three hops.

**Is this AI?** The briefing is deterministic. There is no claim that an AI model verified an attack.

**Does it support multiple users?** Yes. Admin, analyst and viewer roles are enforced by the API. Create teammates in the same tenant; use different tenant identifiers for isolated workspaces. A viewer cannot prepare the scenario or mutate cases. A live containment approval must come from a different administrator.

**What cloud providers are implemented?** AWS inventory and EC2 security-group containment. Azure/GCP adapters, IAM revocation, credential rotation, IP blocking and S3 lockdown are not implemented execution adapters.

**Can I use it in production?** The demonstration validates the local application workflow. Real AWS permissions, Elasticsearch mappings, collector deployment, reviewed dependency relationships and response restoration must be validated separately. See `docs/LIVE_SETUP.md` and `docs/PRESENTATION_CHANGES.md`.

## Stop and resume

```powershell
docker compose -p cloudshield-presentation stop
docker compose -p cloudshield-presentation start
docker compose -p cloudshield-presentation logs --tail=100 dashboard-api
```

Keep the data volume to preserve users, cases and history. The launcher is safe to rerun for a rebuild. To build a separate clean presentation, create a new user with a new tenant identifier rather than deleting your existing records.

## Run without Docker

Use the existing Python/Node instructions in README.md. Open `/demo` after signing in. The API, frontend and worker must all run. Direct Python execution does not automatically read Compose's `.env`; set any environment values in the relevant terminal.
