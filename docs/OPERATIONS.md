# Operating the revised console

## Upgrade and first use

Extract the revised project into a new folder. Preserve your existing project and any production data. The original dashboard stored operational changes only in process memory; there is no durable old database to migrate automatically. Export or document any investigations you need to retain before stopping the old server.

Use the README quick start. The API creates its schema on startup and seeds demo telemetry once for each tenant at first sign-in. Restarting does not overwrite investigation changes. Changing a database from demo to live is rejected; provision a separate volume and explicit live configuration.

For ngrok, point the tunnel at the frontend on port 3000. Add the exact current `https://…ngrok-free.dev` origin to `CLOUDSHIELD_ALLOWED_ORIGINS`, set `CLOUDSHIELD_SECURE_COOKIES=true`, then run `docker compose up -d` to apply the changed environment. Retain the localhost origins only if you also use localhost. Secure cookies require HTTPS; use the tunnel URL for sign-in with this configuration. Do not expose API port 8000 directly.

## Accounts and access

| Role | Permissions |
| --- | --- |
| Viewer | Read scoped console data; save private searches |
| Analyst | Viewer permissions; create/update investigations and request host isolation |
| Administrator | Analyst permissions; environment onboarding, scan/verify, action approval/retry and API schema |

Create/reset users with `scripts/manage_user.py`; passwords are entered interactively and existing sessions are revoked. This is local account management. Enterprise SSO, MFA, password recovery and organization provisioning need an identity-provider integration before an enterprise rollout. Live host isolation requires an administrator other than its requester to approve it.

## Back up and restore

The database contains investigation evidence, environment configuration, session information and audit events. Restrict access and encrypt the host volume/backups according to your deployment requirements. Environment external IDs are stored in this database, so protect backups accordingly.

Create a consistent online backup in Docker:

```bash
docker compose exec dashboard-api python scripts/backup.py /data/cloudshield.db /data/cloudshield-backup.db
docker compose cp dashboard-api:/data/cloudshield-backup.db ./cloudshield-backup.db
```

Choose a new destination filename each time; the script refuses to overwrite an existing backup. Test restoration using a separate stopped instance and volume. Never copy a replacement database over a running SQLite process. Preserve ownership for container UID 10001. Do not use `docker compose down -v` unless you intentionally want to delete the named volume.

## Jobs and incident review

`queued → running → completed` describes a real successful live job. Demo jobs end as `simulated`. Isolation requests start at `pending_approval`, and rejected requests retain their history. A live isolation exception or an interrupted worker yields `needs_review`. Review the actual AWS state and the saved original security groups before requesting retry. Retries require a reason and another approval.

The built-in worker is a single-instance implementation. Keep one Uvicorn worker and one API container using this database. Horizontal scaling needs a shared database, distributed queue and execution coordination. Long provider calls may finish after the HTTP request that created their job; monitor Actions rather than refreshing a POST request.

Archive environments only after pending jobs have finished or been rejected. Archiving hides their snapshots from the current topology and retains case/action history. Pausing prevents queued inventory work from restoring the environment to an active state.

## Health and troubleshooting

- `/api/ready` is a public process readiness check. It does not attest to cloud permissions or incoming logs.
- Authenticated `/api/health` reports the actual data mode, ES connectivity, worker state and latest detection import.
- Check `docker compose logs --tail=100 dashboard-api` using the displayed request/action ID when an operation fails. Public error messages omit provider exceptions and secrets.
- “Verified” inventory access and “active” collector ingestion are separate measurements. Missing collector evidence remains unverified.
- Search uses supported field filters rather than arbitrary Lucene syntax. Inspect `docs/LIVE_SETUP.md` for the ES schema and result-window limits.
- Cookies expire after eight hours. A 401 returns the UI to sign-in. Invalid CSRF or unapproved origins return 403.

Review and rotate application logs under your hosting platform. Application-level append-only audit triggers preserve normal history, but external retention is needed for protection against administrators controlling the database host.
