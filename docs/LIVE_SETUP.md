# Live environment setup

## Deployment configuration

1. Use a separate database/volume from the demo workspace. Never relabel sample records as live.
2. Set `CLOUDSHIELD_MODE=live`, `CLOUDSHIELD_SECURE_COOKIES=true` and `CLOUDSHIELD_ALLOWED_ORIGINS=https://your-exact-origin`.
3. Put the frontend behind your HTTPS reverse proxy. Keep the API, database and supporting services private. Compose publishes only the frontend on loopback by default.
4. Configure `ELASTICSEARCH_HOST` with HTTPS, `ELASTICSEARCH_API_KEY` with a restricted search credential and `ELASTICSEARCH_CA_CERT` if you use a private CA. Mount certificate files into the API container at the configured path. Authentication and certificate verification are not disabled.
5. Provision users with `scripts/manage_user.py` in the live volume. Use separate analyst and reviewer identities.
6. Configure least-privilege AWS workload credentials for the API (instance role, task role or securely mounted SDK profile). The supplied Compose file intentionally contains no cloud credentials. Add your deployment-specific credential mounts or identity configuration.

A health-check success proves process readiness. `/api/health`, available after sign-in, separately reports Elasticsearch connectivity, worker state and the last detection import. No Kafka connectivity or SOAR success is invented.

## Elasticsearch contract

The console queries `siem-logs` and imports `siem-alerts` by default; override `ES_INDEX_LOGS` and `ES_INDEX_ALERTS` when needed. Every document must have a **tenant_id** supplied by trusted ingestion configuration. Never accept this scope from untrusted source events.

Recommended log mapping:

| Field | Mapping | Purpose |
| --- | --- | --- |
| `tenant_id` | keyword | Required authorization scope |
| `environment_id` | keyword | Environment record ID for ingestion health |
| `@timestamp` | date | Event occurrence timestamp |
| `event.ingested` | date | Trusted ingestion timestamp |
| `event.id` | keyword | Stable, unique tie-breaker for pagination |
| `event.dataset` | keyword | Source dataset |
| `event.action` | keyword | Event action |
| `event.outcome` | keyword | Outcome |
| `source.ip` | ip | Source IP filtering |
| `user.name` | keyword | User filtering |

Search supports literal text terms and exact field filters joined by spaces/AND. On live IP mappings, enter the full IP address; wildcard substring searches apply to the displayed keyword fields. It deliberately does not advertise arbitrary Lucene syntax. Result pages are limited to the first 10,000 matching records; narrow time filters for larger searches. Stable sorting requires `event.id`. Statistics aggregate all matching documents independently of the page limit.

A schema template and normalization helper are included in `scripts/es_index_template.json` and `scripts/normalize_for_dashboard.py`. Review and install the template in your Elasticsearch deployment before ingestion; existing indices may require reindexing. The legacy collector output is not automatically compatible with this authenticated tenant-scoped schema.

Import detections into the durable case store:

```bash
python scripts/sync_alerts.py --tenant local --db /data/cloudshield.db
```

Run it under a scheduler appropriate to your deployment, using the same ES environment and database path as the API. The importer filters by tenant, preserves existing case states/notes and uses the detector's stable `alert_id`. In Docker use `docker compose exec -T dashboard-api python scripts/sync_alerts.py --tenant local`.

Detections must include `alert_id`, `timestamp` or `@timestamp`, `rule_name`, `severity`, `risk_score`, and `tenant_id`. Use `asset_id` matching the inventory's canonical ID for reliable incident-to-asset navigation.

## AWS onboarding

Register an environment with the account ID, region, role ARN and a unique external ID. The role ARN must belong to the declared account. Configure the target role's trust policy to allow the API's deployment identity to call `sts:AssumeRole` with that external ID.

Inventory checks call `sts:GetCallerIdentity`, `ec2:DescribeInstances`, `rds:DescribeDBInstances`, `s3:ListAllMyBuckets` and `iam:ListRoles`. Grant only the permissions your deployment requires. An AccessDenied fails verification; it does not return demo inventory. The AWS SDK paginates all supported inventory calls.

EC2/RDS inventory is regional; S3/IAM is account-wide and marked accordingly. Avoid registering the same account's global resources under multiple regions if you want deduplicated global counts. Live collection does not infer application-to-database relationships from mere subnet membership. Add evidence-backed relationship ingestion for a richer live propagation graph. Unknown criticality remains unknown until classified.

“Verified” means these inventory permissions succeeded. Collector health separately uses `environment_id` and `event.ingested`: active when the latest ingestion is within 15 minutes, stale when older, unverified when absent, unavailable when ES cannot be queried. An empty account can be verified without having active collectors.

## Live host isolation

Keep `CLOUDSHIELD_ALLOW_LIVE_ACTIONS=false` until staging validation completes. To configure host isolation:

- Create a dedicated security group with **no inbound or outbound rules** in the target instance's VPC.
- Supply its ID when registering the environment.
- Grant the response role narrowly scoped permissions for `ec2:DescribeSecurityGroups`, `ec2:DescribeInstances` and `ec2:ModifyInstanceAttribute`.
- Set `CLOUDSHIELD_ALLOW_LIVE_ACTIONS=true` in the intended deployment.
- Request the action as one user; approve it as a different administrator.

The worker records original security groups before modification, verifies the resulting groups and records the AWS request ID. Review history for rollback information. This adapter manages instance security-group membership, not guest endpoint isolation or every multi-interface topology. Test supported instance/network configurations before production use. IAM/secret rotation adapters remain manual recommendations.

A timeout can occur after AWS has already applied the change. Such a job becomes `needs_review`; it is never retried automatically. Confirm actual cloud state, record a reason, request retry and obtain approval again.

No real AWS credentials or production service connection was available during package validation. Integration tests use controlled SDK doubles, including permission failure and ambiguous timeout cases.

## Presentation v5 ingestion and relationship changes

The updated writer uses the canonical nested schema and the `siem-logs` / `siem-alerts` index defaults. Configure trusted `CLOUDSHIELD_TENANT_ID` and `CLOUDSHIELD_ENVIRONMENT_ID` in collector/detector deployment configuration. Install the index template before ingestion. Legacy indices still require explicit migration/reindexing.

`python -m detection.src.main` now starts the Kafka consumer; the demo API uses the evaluator directly and needs no Kafka. Use a supervised process and a unique consumer group for each configured scope. Correlation is in memory; state recovery across restarts still needs a production design.

Reviewed relationships can be imported after a live inventory snapshot exists:

```bash
python scripts/import_relationships.py relationships.json --tenant local --db data/cloudshield.db
```

The JSON file is an array with `source`, `target` (canonical inventory IDs), `relation`, a meaningful `evidence` reference and timezone-bearing `observed_at`. The importer validates all input before writing records. It accepts routes_traffic, queries_db, reads_storage, reads_secret, assumes_role, authenticates_with and ssh_management. Such imports document reviewed reachability, not proven exploitability.
