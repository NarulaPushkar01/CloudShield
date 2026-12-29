# CloudShield

This edition covers AWS and Windows/Linux VMs. The VM Endpoints section enrolls machines individually and shows their heartbeat, searchable logs and alerts. The existing stylesheet is preserved.

The lab pipeline sends normalized events through Kafka. YAML rules detect events and Redis tracks ordered sequences. Elasticsearch stores searchable telemetry. The dashboard links alerts to evidence and NetworkX dependency analysis. Gemini can explain upstream and downstream impact when configured. AWS response policies are scoped to an environment and exact rule.

Start with [VM_LAB.md](docs/VM_LAB.md). It includes the Windows Docker launcher, agent setup for each OS and guidance for checking three separate VM feeds. [SCOPE_ALIGNMENT.md](docs/SCOPE_ALIGNMENT.md) covers AWS, Gemini, SOAR and validation. [VALIDATION.md](VALIDATION.md) records the checks performed on this package.

The previous P1–P3 download remains a separate release. This edition omits the earlier Azure/GCP, threat intelligence, notification, retention and reporting screens. The bundled Docker lab uses separate volumes.
