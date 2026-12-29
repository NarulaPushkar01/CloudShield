# Validation — CloudShield

| Check | Result |
|---|---|
| Backend regression suite | 64 tests passed, including tenant and VM isolation, ordered sequence replay with a Redis test double and validation evidence matching |
| Frontend suite | 25 tests passed |
| Vite production build | Passed |
| Three-VM HTTP smoke | Three synthetic enrolled machines, 15 events, three independent detections and duplicate replay handled |
| CSS | Source files compared byte for byte with the P1–P3 release |

The workspace had no Docker runtime or attached Windows/Linux VMs. The complete Compose deployment, native collectors, live Kafka/Redis/Elasticsearch, AWS actions, Gemini and Caldera/Atomic exercises still require verification in the lab. The synthetic test does not establish throughput or response time on hardware.

Run the backend tests with `python -m pip install -r requirements-test.txt` followed by `python -m pytest`. Run `python scripts/smoke_three_endpoints.py` for the HTTP smoke. In `dashboard/frontend`, run `npm ci`, `npm test` and `npm run build`.
