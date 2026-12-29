# Presentation edition v5 — implementation and limits

## Applied changes

- Added `/demo`, authenticated `GET/POST /api/demo/scenario`, and `GET /api/capabilities`. There are now ten concrete page routes and 36 API operations.
- Added an atomic, tenant-scoped, repeatable 12-event replay using the actual evaluator. It produces six detections and excludes two benign controls. Stable IDs and insert-only replay preserve investigation updates.
- Linked detections to their actual persisted matching logs. A failed-login threshold includes all five event IDs. Evidence lookups remain tenant-scoped.
- Added explicit nested-field predicates: AdministratorAccess ARN, destination port 3389/4444, and successful sensitive S3 reads of at least 10 MiB. Account creation and credential-use signals use more cautious names.
- Correlation uses event timestamps, trusted scope, duplicate IDs and a cooldown. LOW severity now scores 25. Score provenance appears in investigations; zero reachability is LOW rather than MEDIUM.
- Rebased curated demo timestamps into one recent session window. Existing sample timestamps receive a one-time migration without resetting case status, ownership or notes.
- Canonicalized S3 aliases and duplicate IAM demo nodes; added provenance, filtered graph views, criticality legends and asset selection during case creation. Local chart labels now follow the chosen timezone.
- Removed unsupported action-filter types. The sample environment's ingestion status is explicitly simulated.
- Added a reviewed live-relationship importer that requires canonical tenant inventory endpoints, timestamps and evidence references; live AWS inventory alone still does not infer access.
- Updated legacy ingestion to nested canonical ECS, trusted deployment scope, stable IDs and dashboard-compatible index defaults. The detector CLI now runs its consumer with explicit group/commits rather than just a sample self-test.
- Disconnected Kafka sends return failure; sends await acknowledgements. ES spools retain failed records on partial replay and use stable IDs on retry. One process must own each spool path.
- Moved case/action filtering and pagination into SQL and narrowed worker claiming to queued jobs. Documented session-cookie and CSRF requirements in the API schema.
- Added Windows/Linux launchers that use a separate presentation deployment on port 3001 by default and a step-by-step presentation guide.

## Deliberate boundaries

This release is a presentation-ready local demonstration, not a certified production SIEM. It preserves demo labels and disabled live actions. It does not add unsupported Azure/GCP integrations or pretend that all 14 MITRE tactic categories are effectively detected.

Real Elasticsearch, Kafka, AWS, Docker Desktop and the reverse proxy need staging validation in the target environment. In-memory threshold state is not checkpointed across detector restarts. Kafka and Elasticsearch delivery are not a distributed transaction; durable offsets/IDs reduce duplication but do not establish exactly-once processing. Use one process per spool and review failures before restart/replay.

Live host isolation still manages EC2 security-group membership only. No live restoration adapter or restore API is provided; previous security groups are recorded for an approved manual rollback runbook. Do not present it as guest isolation or universal multi-interface containment. Live graph relationships need reviewed evidence imports; absent paths do not prove isolation. Application list pagination is improved, but graph traversal, overview aggregation and the SQLite/single-worker deployment are not load-tested for enterprise scale.

The new UI has DOM regression and production-build checks. Actual browser/mobile layout, Docker builds and real cloud calls were not exercised in this execution environment. The previously running app on the user's Windows machine is not changed by downloading this source archive.
