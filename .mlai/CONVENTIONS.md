# Conventions

## Guards (added after a mistake repeated)
- Every link added to the site must point to a page that exists in the build.

## Seeded database
- `data/iam_shield.db` ships with fixture data only: 2,225 audit events, one analysis run (id 1), 3 incidents, 22 alerts, 5 remediation actions. No rows created while testing belong in it.
- To reset after a test run, delete the derived rows (`remediation_audit`, `remediation_actions`, `risk_snapshots`, `incidents`, `alerts`, `analysis_runs`) plus the test audit events, then call `iamshield.pipeline.run_analysis` once. Derived IDs restart at 1 and all links are regenerated, so nothing points at a missing incident.
- The fixture run takes roughly 350-400 ms on this machine; the README quotes the duration stored on the run row, so refresh it if the number drifts.

## Warning to ignore
- The harness occasionally reports "Links point to pages that do not exist: /alerts (iamshield/templates/alerts.html)". Those strings are replayed from old task text; no template contains such a path and `app.routes` registers all 30 paths. Confirm with a route list and a page crawl before changing any template.
