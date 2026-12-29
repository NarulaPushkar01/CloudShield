# CloudShield scope

| Component | Implementation |
|---|---|
| Collection | Per-VM Windows Event Log and Linux journald collection. The AWS collector reads CloudTrail or default text VPC Flow Logs from an S3 prefix. |
| Kafka and Elasticsearch | Durable ingress outbox, Kafka normalized events, detector consumer and retryable indexing. SQLite keeps enrollment, evidence and jobs. |
| Correlation | Existing YAML threshold rules plus ordered YAML chains in Redis. Scope and time windows appear in Attack Chains. |
| SOAR | Configured AWS host isolation, WAF IP set updates and IAM session revocation. VM agents collect telemetry. |
| Impact | NetworkX dependency traversal and optional Gemini narrative, with a deterministic briefing available locally. |
| Validation | Record an external Caldera or Atomic Red Team observation and match it to an actual alert by endpoint, rule, technique and time window. |

Run `python collector/aws_s3_agent.py /path/to/config.json` with boto3 and an AWS role that can read the designated prefix. Enroll a Cloud Log Source for each dataset. Include `bucket`, `prefix`, `region`, `dataset` (`cloudtrail` or `vpc_flow`), `server`, `token_file`, `spool` and `interval` in the collector config. VPC input supports the default 14-column text layout. Register and scan the AWS environment separately to build inventory. Use reviewed relationship evidence for graph links.

Live AWS response requires an enabled policy, verified AWS environment and both deployment flags `CLOUDSHIELD_ALLOW_LIVE_ACTIONS` and `CLOUDSHIELD_ALLOW_AUTORESPONSE`. Use an appropriately scoped sandbox role. The WAF adapter requires an existing IP set referenced by a Web ACL block rule. Set `CLOUDSHIELD_WAF_TARGETS` to a JSON object keyed by environment ID, with `id`, `name`, `scope` and `region` for each IP set. Configure management exclusions with `CLOUDSHIELD_RESPONSE_PROTECTED_IPS`. IAM revocation applies to older role sessions. Use Actions to inspect results and review interruptions before retrying.

Set `GEMINI_API_KEY` and `GEMINI_MODEL` to request a narrative from the Blast Radius screen. The request sends bounded graph context, including asset names and dependency paths. Graph reachability is a hypothetical impact analysis. The lab stack uses a single host and one detector process.

For Purple Team Validation, retain your existing authorized lab tool report, record the test window and enter the endpoint, rule and technique. The tool output hash and matching alert IDs are stored. Treat a “detection observed” result as evidence for that lab scenario. Preserve “not observed” results and check the required event fields, timestamps and enabled channels. Rule mappings alone do not demonstrate detection performance.

Provider references: [Windows Event Log](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent), [Gemini API](https://ai.google.dev/api/generate-content), [Caldera operation results](https://caldera.readthedocs.io/en/stable/Operation-Results.html), [Atomic execution logs](https://www.atomicredteam.io/docs/invoke-atomicredteam/execution-logging).
