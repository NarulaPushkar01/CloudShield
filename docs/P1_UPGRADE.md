# CloudShield P1 operations release

## What this release implements

This is the first implementation stage of the P1/P2/P3 roadmap. It implements all six P1 feature groups: continuous authenticated ingestion, source health, rule management/testing, correlation/noise reduction, contextual risk and evidence provenance. It also adds an administrative audit viewer and incident-to-response linking. P2/P3 items not listed here remain future work; this release does not claim production certification, full MITRE coverage, MFA, multi-cloud collection or autonomous containment.

The baseline is the newer CloudShield-SIEM-presentation source archive. It retains the walkthrough, improved rule predicates, event evidence, reviewed relationship imports and existing role/approval protections. The older uploaded archive was compared during the initial audit. This ZIP is source code, not a copy of the running Windows database, credentials or unuploaded edits.

## Upgrade on Windows

1. Keep your existing project folder and database/volume as a backup. Extract this ZIP into a new folder.
2. If you previously used `start-demo.ps1`, run this from the new folder:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start-demo.ps1 -Port 3001
   ```

   This uses the existing `cloudshield-presentation` Compose project and named volume. New database tables are additive; existing accounts, cases and notes remain. If your installed Compose project has a different name, use that existing name explicitly instead. Do not run `docker compose down -v`.

3. Sign in with your existing account. For a genuinely fresh database only, create an administrator:

   ```powershell
   docker compose -p cloudshield-presentation exec dashboard-api python scripts/manage_user.py pushkar --role admin
   ```

   The script prompts privately. Running it for an existing username resets that user's password and revokes their sessions.

4. Open **Source Health**, **Detection Rules**, **Correlations & Exceptions** and **Audit History** in the sidebar.

Before rebuilding an existing deployment, a consistent backup can be made inside its API container:

```powershell
docker compose -p cloudshield-presentation exec dashboard-api python scripts/backup.py /data/cloudshield.db /data/pre-p1-backup.db
docker compose -p cloudshield-presentation cp dashboard-api:/data/pre-p1-backup.db ./pre-p1-backup.db
```

The backup command intentionally refuses to overwrite an existing file. Use another filename for later backups. Downgrade by restoring the backup to a separate volume/database; do not rely on older code understanding new records.

## Demonstrate the complete P1 flow

1. Open **Source Health → Create local environment**. This creates an on-premises environment without AWS credentials. It cannot run AWS inventory scans.
2. Enter a source name, choose the new environment and select dataset **cloudtrail**. Enroll it and save the displayed credential in a private local file, for example `secrets/source.token`. It is shown once. Do not commit it or share it.
3. From the extracted project root:

   ```powershell
   python scripts/generate_ingestion_sample.py --output collector-input/events.jsonl
   python collector/agent.py --url http://localhost:3001 --token-file secrets/source.token --file collector-input/events.jsonl --checkpoint collector-state/checkpoint.json --deadletter collector-state/rejected.jsonl
   ```

4. Source Health should show accepted events and a heartbeat. Six failed sign-ins plus one benign successful sign-in produce one grouped brute-force detection. Open it to see raw records, checksums, rule version, score factors and the correlation group.
5. The agent keeps running and sends a heartbeat even when the file is idle. Append another sample batch by rerunning the generator. Stop with Ctrl+C.
6. Reprocessing the same event IDs deduplicates them. Changing content while reusing an ID is rejected instead of replacing evidence. Use a new ID for a genuinely different event.
7. In **Detection Rules**, inspect `RULE-AWS-001`, use its JSON test editor, run malicious and benign test samples, and publish a version. Version history can load an old version for republishing. Only administrators publish; analysts can test; viewers can inspect.
8. In **Correlations & Exceptions**, add an exact grouping-value exception with a reason and expiry. Exceptions retain the logs and record suppression in the audit history.

**Demo mode labels all collected events as simulated and never executes AWS response actions.** This walkthrough validates the collection/detection path, not real cloud monitoring.

## Collect actual Linux journal events

On a host where you are authorized to read the journal:

```bash
mkdir -p collector-input collector-state secrets
# Save the source credential privately as secrets/source.token and restrict permissions.
chmod 600 secrets/source.token
journalctl -f -o json >> collector-input/events.jsonl
```

Run the journal export in its own terminal/service. Enroll a **syslog** source in Source Health, then run:

```bash
python3 collector/agent.py --url https://YOUR-CLOUDSHIELD-HOST \
  --token-file secrets/source.token --file collector-input/events.jsonl \
  --format journald --checkpoint collector-state/journal.json \
  --deadletter collector-state/journal-rejected.jsonl
```

Publish the rule in `examples/ssh-failures-rule.json` through Detection Rules. The journal adapter normalizes sshd failed/accepted authentication messages and preserves the original journal record. It uses the journal timestamp and cursor, so retries are deterministic. Other messages remain searchable as `syslog_message`; they do not automatically become alerts.

For Windows, AWS and other producers, supply normalized JSONL with a stable event ID, timezone-bearing event timestamp, `event.action`, `event.dataset`, `event.outcome` and relevant source fields. The API accepts the five documented datasets; this does not imply that every vendor's raw format is automatically parsed. Existing experimental Kafka/collector modules remain in the repository but are not the primary P1 runtime.

## Live mode and Elasticsearch

1. Use a **separate database/volume** from demo. The mode guard prevents mixing sample and live state.
2. Configure HTTPS on the console, exact allowed origins, secure cookies, an HTTPS Elasticsearch endpoint, its CA certificate and an API key with appropriate access. Mount the CA file into the container if used.
3. Install canonical mappings with a setup credential:

   ```bash
   python scripts/setup_elasticsearch.py
   ```

   It reads `ELASTICSEARCH_HOST`, `ELASTICSEARCH_API_KEY`, optional `ELASTICSEARCH_CA_CERT` and `ES_INDEX_LOGS` (default `siem-logs`). Existing incompatible indices require a reviewed reindex/migration; the script does not rewrite them. Runtime indexing credentials can be narrower than setup credentials.
4. Configure `CLOUDSHIELD_MODE=live`, `CLOUDSHIELD_SECURE_COOKIES=true` and `CLOUDSHIELD_ALLOW_LIVE_ACTIONS=false`. Use your deployment's HTTPS reverse proxy and the same origin in `CLOUDSHIELD_ALLOWED_ORIGINS`.
5. Enroll sources and start the collector. The API runs detection synchronously after durable acceptance; **no separate Kafka service or alert-sync schedule is needed for this P1 ingestion path**. The existing worker drains the Elasticsearch outbox. External legacy ES detections still use the older scheduled importer if required.
6. Source Health reports pending index delivery. An Elasticsearch outage does not discard accepted events. Search/overview in live mode reflect indexed data; incident evidence remains available from the durable receipt store before indexing completes.

Optional containerized collection: `docker compose -f docker-compose.collector.yml up -d --build`, with `COLLECTOR_URL`, `COLLECTOR_TOKEN_FILE` and optionally `COLLECTOR_FORMAT=journald` configured. The URL must be HTTPS from that container. The collector mounts the input directory read-only and persists its checkpoint/dead-letter records in its own volume. Ensure the token file can be read by container UID 10001 without granting unnecessary access.

## Detection and risk semantics

- Rule conditions support exact scalar comparisons, `in` and numeric `gte`; unknown operators are rejected.
- Thresholds group by the configured field, tenant and environment, use event occurrence time and persist in SQLite. Event-time windows retain out-of-order events within the current watermark window. Older matching events are preserved but counted as late and excluded from that window.
- Rule publishing creates an immutable historical version and a fresh threshold scope. Disabling a rule does not delete its existing incidents.
- Repeat matches during `suppression_seconds` enrich the same incident, preserving its owner, notes, disposition and status. The evidence table retains all associated IDs; the inline summary lists at most 500 and the paginated evidence endpoint provides the complete set.
- Correlation groups share environment and asset (or user/IP fallback) within a **fixed 15-minute event-time bucket**. They are an investigation aid, not a multi-stage attack verdict.
- Exact exceptions are scoped to environment, rule and grouping value, require a reason and expire within 30 days. They suppress matching detections, not log storage.
- Contextual score = capped sum of severity (15/30/50/65), known asset criticality (0/5/10/15), public exposure (0/5), matching-event volume (0–10) and corroborating rules (0–15). Scores are snapshots of the evidence at the last match. They are not probabilities. Other incidents in a group are not retroactively rescored when a new rule fires.
- Raw JSON and a SHA-256 checksum accompany each ingested event. The application does not overwrite an accepted event with different content. This is provenance/integrity support, not an independently tamper-proof forensic archive.
- Source credentials are random, stored only as hashes, revocable and rotatable. They grant ingestion for one tenant/environment/dataset and cannot read cases or administer the console. Supplied tenant/environment fields are overridden by enrollment scope.
- Linked response requests remain subject to the existing role and approval checks. No new action executes automatically when a rule matches.

## Limits and remaining roadmap

- P1 is designed for a single API/worker instance and modest lab telemetry volumes. Run one Uvicorn worker. SQLite write transactions serialize detection and replay handling.
- Maximum request: 1 MiB, 100 events; maximum individual event: 64 KiB. The collector sends only complete newline-terminated records and writes permanent validation failures to its local dead-letter file.
- The collector retries from its checkpoint on delivery failures. Ensure rotated files are drained before replacement; copy-truncate rotation is not a guaranteed-lossless input method. Dropped-record health counts are diagnostic, not exactly-once accounting across crashes.
- Keep adequate disk space. P1 retains receipts, raw evidence, rule history and audit events; automatic retention/archival policies and high-availability scaling are P3 work.
- Source connection health uses heartbeat age; telemetry freshness uses event occurrence time. An idle collector may be active while its telemetry is stale. An offline transition creates a visible Source Health warning and audit event; external email/webhook notifications are P2 work.
- No real AWS tenant, real production Elasticsearch deployment, Windows Docker runtime or live cloud containment was exercised in the development environment. The test suite covers SDK failures/doubles and a real local HTTP ingestion flow.
- P2 remains: richer hunting/export, case tasks/SLAs/reports, external notifications and intelligence enrichment, broader tested rule coverage, additional response adapters, user administration/MFA.
- P3 remains: expanded cloud discovery, Azure/GCP integrations, retention/archival, scale-out operation and behaviour analytics.
