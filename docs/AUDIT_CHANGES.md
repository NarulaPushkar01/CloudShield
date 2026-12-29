# Audit recommendations and implementation record

This is the change record for the revised source package. The existing ngrok deployment must be replaced on its host to use these changes. “Implemented” means implemented and covered by the validation described in `VALIDATION.md`; it does not imply production cloud credentials were available.

| Area / recommendation | Revised behavior | Status / deployment requirement |
| --- | --- | --- |
| Topology route crash | Object-valued hops are rendered as asset/relationship steps; integer `hop_count` is explicit | Implemented |
| Node types and graph metadata | Registered default ReactFlow nodes; consistent asset ID, type, criticality and provenance | Implemented |
| Unknown assets / invented metadata | Unknown metadata remains UNKNOWN; missing role/subnet nodes have explicit types | Implemented |
| Unbounded paths / false propagation | Bounded path enumeration; subnet membership and protective relationships excluded from attack propagation | Implemented; inferred reachability is labeled hypothetical |
| Stale quick filters | URL state directly determines the next request; obsolete responses are ignored | Implemented |
| Global search ignored | Search navigates to `/logs?q=…`; direct URLs, back/forward and reset preserve intended state | Implemented |
| Time filtering and result counts | Timezone-aware API validation, selected ranges, stable sorting, pagination and independent totals | Implemented; live ES window capped at 10,000 |
| Saved searches button | Per-user durable searches with query/dataset/time parameters | Implemented |
| Fake log volume / charts | Counts, datasets and event series derive from real selected records or ES aggregations | Implemented |
| Active/contained counter mismatch | Counts use exact current statuses and the same durable case source | Implemented |
| False-positive KPI | Only adjudicated dispositions form the denominator; unknown displayed when none exist | Implemented |
| Zero replaced by defaults | Risk 0 and empty result counts are preserved | Implemented |
| Fake service/collector health | Process, ES, worker, inventory verification and ingestion evidence reported separately | Implemented; collector health requires trusted ingestion metadata |
| Synthetic incident timeline | Recorded events, actors, timestamps and case notes replace fabricated notifications/containment | Implemented |
| Case ownership and resolution | Analyst/admin owners, legal transitions, mandatory notes and retained dispositions | Implemented |
| Lost updates | Optimistic revision conflicts return 409 rather than silently overwriting work | Implemented |
| Related alerts and evidence | Case creation supports related IDs; investigation updates accept notes/evidence references | Implemented |
| Ephemeral cases/actions/config | SQLite WAL persistence and backup utility | Implemented; single application instance |
| Incident → wrong blast asset | Resolve canonical or unique matching IDs; unresolved assets have no fabricated link | Implemented |
| Blast graph/narrative mismatch | Both derive from the same asset snapshot; structured recommendation schema | Implemented |
| Missing recommendation descriptions | Typed title/description/supported fields | Implemented |
| Dead Execute controls | Explicit request/approval/job flow for host isolation; unsupported adapters shown as manual | Implemented; IAM revocation/secret rotation remain manual |
| Misleading AI claims / Markdown tables | Deterministic briefing, labeled simulation and GFM tables; no external LLM submission | Implemented |
| Unauthenticated reads/writes | Local users, salted PBKDF2 hashes, HttpOnly sessions and login throttling | Implemented; enterprise identity integration remains deployment work |
| Cross-tenant access | Tenant scope comes from the authenticated session for cases, jobs, inventory, queries and imports | Implemented |
| Cross-site mutations / wildcard CORS | Exact origin allowlist, SameSite cookies and CSRF tokens | Implemented; set actual HTTPS origin |
| Repeated action execution | Idempotency keys, durable jobs, approvals and saved provider references | Implemented |
| Ambiguous retries / crashes | Interrupted/uncertain live operations require reconciliation and renewed approval | Implemented |
| Real containment safety | Quarantine group verified, original groups recorded before change, AWS result verified | Implemented for EC2 security-group isolation only; stage with your AWS configuration |
| Add environment equals onboarded | Registration, permission verification, inventory scan and collector evidence have distinct states | Implemented |
| Silent cloud failure → demo fallback | Explicit demo/live modes with separate databases; failed live calls never return sample inventory | Implemented |
| Cloud inventory completeness | Pagination for EC2, RDS, S3 and IAM; account/region verified | Implemented; global resources across multiple registered regions require deduplication policy |
| Duplicate registrations | Account+region duplicate rejected while active; archive retains history | Implemented |
| Pause/archive | Queued scans respect pause; pending jobs prevent archive | Implemented |
| MITRE coverage overclaim | Unique technique counts and explicit bundled-catalog scope | Implemented; runtime effectiveness is not represented as measured |
| Unsafe infrastructure defaults | Unauthenticated infrastructure containers removed from dashboard Compose; backend private, frontend loopback only | Implemented; configure externally secured ES for live use |
| Browser points to its own localhost API | Same-origin `/api` via Vite/Nginx | Implemented |
| Unsupported navigation / errors | True 404, route error boundaries, visible API failures and session expiry handling | Implemented |
| Mobile and keyboard operation | Responsive sidebar, skip link, native dialogs, labeled forms, asset list and chart data table | Implemented; final browser/assistive-technology review required |
| Ambiguous timestamps | Full dates with UTC/local preference; ingestion, snapshot and job times retain distinct meanings | Implemented |
| Obsolete/dead dashboard files | Old pages, permissive route modules, in-memory state service, CRA template and unused spinner removed | Implemented; original upload preserved separately |
| Build/dependencies | Vite migration, lockfiles, separate graph/chart/Markdown chunks and current dependency audit | Implemented; see validation scope |
| Collector/detection compatibility | Trusted normalization helper, ES schema and idempotent detection importer | Implemented integration contract; connect your actual collectors and schedule imports |
| Tests and operating instructions | Isolated regressions, real HTTP smoke utility, install/live/backup instructions | Implemented; no production AWS or ES run claimed |

## Route coverage

All nine UI route patterns were revised: `/`, `/alerts`, `/alerts/:alertId`, `/logs`, `/topology`, `/blast-radius`, `/mitre`, `/environments`, `/actions`. Authentication and unknown-route states were added. The API's authoritative route/schema export is `docs/openapi.json`; production access to `/api/openapi.json` requires an administrator.

## Integration boundaries

The console does not claim end-to-end live detection merely because the UI runs. The legacy collector/detection/response experiments remain available in their directories, and their optional dependency files are outside the audited dashboard dependency set. Adapt collectors to the trusted tenant/environment schema, install the ES template, run detection imports and validate permissions before switching to live mode. Rich live attack relationships need evidence-backed ingestion; subnet placement alone does not establish lateral-movement reachability.

Enterprise SSO/MFA, shared multi-instance workers, external immutable audit retention, additional response adapters and production cloud validation remain explicit integration work. No credentials, session database, generated local data or node_modules are shipped in the revised ZIP.
