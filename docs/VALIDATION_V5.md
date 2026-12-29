# Presentation edition v5 — validation record

Date: 11 November 2026. Validation used isolated temporary databases and generated credentials. No production resource was modified.

| Check | Result | Scope |
| --- | --- | --- |
| Backend suite | 38 tests passed | 29 existing API tests plus nine presentation, detection, delivery, migration and relationship-import regressions |
| Frontend DOM suite | 17 tests passed | 13 existing page tests plus four guided-walkthrough tests |
| Frontend production build | Passed | Vite builds actual ReactFlow, chart and Markdown bundles plus the new walkthrough chunk |
| Actual HTTP smoke | Passed | Uvicorn process, login/CSRF, persisted cases, environment worker job, 12-event/6-detection replay, five linked failed-login logs, approved host-isolation simulation, audit sequence and logout |
| Python syntax | Passed | Changed API, detector, collector, model and helper modules compile |
| API schema export | 36 operations | Version 5.0.0, session-cookie declarations and CSRF mutation headers |
| Archive integrity | Checked during packaging | Source hashes and ZIP CRC checks |

The original 36-test backend run passed as a group; the two final migration/relationship additions were then included in a nine-test presentation-module run that also passed. Frontend validation ran after the final UI changes. A Starlette/httpx deprecation warning remains in the test transport.

## Reproduce

Use Python 3.12 and Node 24. Install `dashboard/api/requirements.lock.txt` and run:

```bash
python -m pytest
python scripts/smoke_demo.py
cd dashboard/frontend
npm ci
npm test
npm run build
```

## Verification limits

Docker and Nginx executables were unavailable here, so Docker image builds, Compose networking, reverse-proxy behavior and the PowerShell launcher were not executed. The launcher commands and configuration were reviewed. The build and DOM tests do not verify real browser graph layout or mobile appearance; review those on the target machine.

There was no real AWS role, Elasticsearch cluster or Kafka broker. Provider/delivery failure checks use controlled doubles. Production multi-interface host containment, manual restoration, collector supervision, persistent correlation state and scale/load behavior remain deployment work. The release does not claim a fresh dependency vulnerability audit; `docs/dependency-audit.json` is retained as a prior point-in-time record.

The archive has not replaced the project running on the user's Windows host. Follow `PRESENTATION_GUIDE.md` to launch the separate presentation project and inspect it locally.
