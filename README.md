# IAM Shield

Intelligent cloud identity and privilege-escalation detection. IAM Shield models an
AWS IAM estate as a permission graph, scores behavioural anomalies in the audit
log, correlates both into incidents, and stages least-privilege fixes with a
dry run, a blast-radius estimate and an approval gate.

It runs entirely on a self-contained replay fixture (no AWS account, no
credentials, no network calls) so the whole pipeline can be demonstrated and
measured end to end.

## What it does

| Stage | Module | Output |
| --- | --- | --- |
| Effective permissions | `iamshield/permissions.py` | Principal → action map that respects Allow/Deny precedence, permissions boundaries, trust policies and wildcard expansion over a 103-action catalogue |
| Graph analysis | `iamshield/analysis/graph.py` | Escalation paths to admin or crown-jewel resources, residual over-grants, conflicting access controls |
| Behavioural detection | `iamshield/analysis/anomaly.py` | Per-event anomaly score, clustered behaviour alerts, deploy-related change points |
| Risk scoring | `iamshield/analysis/risk.py` | Explainable 0–100 composite with weighted components and amplifiers |
| Correlation | `iamshield/analysis/correlation.py` | One incident per attack, static findings attached by topology |
| Remediation | `iamshield/remediation.py` | Typed runbook proposals with dry run, approval, execution, rollback and an append-only audit trail |
| Evaluation | `iamshield/evaluation.py` | Precision, recall, F1, time-to-detect and alert compression against ground-truth labels |
| Console | `iamshield/web.py`, `iamshield/web_graph.py`, `templates/` | Cinematic HTML console plus a JSON API |

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 -m uvicorn main:app --host 0.0.0.0 --port 3000
```

Open `http://localhost:3000`. On first start the app creates `data/iam_shield.db`,
loads the replay fixture and runs one analysis, so the dashboard is populated
immediately. `npm run dev` and `npm start` launch the same uvicorn server.

## Pages

| Route | Chapter | Content |
| --- | --- | --- |
| `/` | Landing | Public front door: the escalation chain replaying hop by hop, live risk score, this run's numbers and incidents, then into the console |
| `/overview` | Overview | Live risk score with its evidence, top risky identities, open incident, headline counts, and the replay input panel |
| `/identities` | Identities | Every principal ranked by composite risk, with severity and drivers |
| `/identities/{id}` | Identity | Effective permissions, escalation paths out, over-grants, alerts and remediation for one principal |
| `/graph` | Privilege graph | Interactive path replay: escalation chain revealed node by node, lanes by entity type |
| `/incidents` | Incidents | Correlated incidents with severity, risk and alert counts |
| `/incidents/{id}` | Incident | Timeline, evidence, contributing alerts and attached fixes |
| `/alerts` | Alerts & findings | Filterable alert stream (`kind`, `severity`, `q`) across behavioural, static and change-point findings |
| `/remediation` | Remediation | Proposal queue with dry run, approve, reject, execute, roll back |
| `/evaluation` | Replay evaluation | Detection scorecard and per-label outcomes |

## JSON API

All endpoints are read-only except remediation transitions.

```
GET  /api/health                      app status, run id, counts
GET  /api/principals                  principals with risk
GET  /api/principals/{id}             one principal: permissions, paths, alerts
GET  /api/alerts?kind=&severity=&q=   alert stream
GET  /api/incidents                   correlated incidents
GET  /api/incidents/{id}              incident detail with evidence
GET  /api/graph?principal=            graph view for rendering
GET  /api/evaluation?run_id=          scorecard for a run
GET  /api/remediation                 remediation actions
GET  /api/runs                        the last 20 analysis runs with stats
POST /api/analysis/run                run the pipeline again with the environment settings
POST /analysis/run                    HTML form: run with operator inputs (baseline days, anomaly threshold, correlation window)
POST /telemetry/events                HTML form: add one audited call to the replayable telemetry
POST /api/remediation/{id}/{verb}     verb = dry-run | approve | reject | execute | rollback
POST /remediation/{id}/{verb}         same verbs from an HTML form (303 redirect)
```

Interactive API docs are at `/docs`.

## How detection works

**Effective permissions.** Policies are parsed into statements and evaluated the
way IAM does: explicit `Deny` wins, an attached permissions boundary caps the
result, conditional statements are not treated as unconditional grants, and
trust policies decide whether `sts:AssumeRole` succeeds. Wildcards are expanded
against the bounded action catalogue in `iamshield/permissions.py`, each action
carrying a severity weight (`critical` for IAM mutation, `high` for secret and
data access, and so on).

**Escalation paths.** The graph searches over the escalation primitives that
actually matter, not every permission edge:

- user takeover — `iam:AttachUserPolicy`, `iam:PutUserPolicy`, `iam:CreateAccessKey`, login-profile actions
- role takeover — `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`
- policy versioning — `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`
- assume-role chaining through trust policies
- `iam:PassRole` combined with compute (`lambda:CreateFunction`, `ec2:RunInstances`, `glue:CreateDevEndpoint`)

Each hop is weighted (`modify` 0.95, `passrole` 0.90, `update_trust` 0.85,
`assume` 0.70), and paths are ranked by the weakest hop so a chain is only as
strong as its most doubtful link. `EscalationPath.explanation` carries the
human-readable reason for every path.

**Behavioural anomalies.** A per-principal baseline over the first 7 days
(`IAM_SHIELD_BASELINE_DAYS`) learns hour-of-day activity, the action/resource/
source-IP/user-agent vocabulary and the failure rate. Each event then scores
additive evidence — source novelty 0.60, crown-jewel access 0.55, action novelty
0.50, volume spike 0.50, privilege attempt 0.50, failure burst 0.45, MFA drop
0.45, resource novelty 0.40, user-agent novelty 0.25, off-hours 0.22 — combined
with a noisy-OR so overlapping signals saturate rather than stack past 1. An
alert needs a cluster of scored events above `IAM_SHIELD_ANOMALY_THRESHOLD`
(default 0.62). A step test (change-point) flags volume shifts after deploys as
informational findings, not incidents, so a release is not reported as an attack.

**Risk score.** `45% behaviour + 35% graph + 20% over-grant`, with two
amplifiers when the evidence exists: an escalation path ending at an
administrator, and reachability of a crown-jewel resource. Severity bands are
critical ≥ 80, high ≥ 60, medium ≥ 40, low ≥ 20. Every snapshot stores its
`breakdown`, so the console can show why a score is what it is.

**Correlation.** Behavioural alerts merge when they share a principal and
overlap in time (default 25-minute window), or share a source IP or crown-jewel
target — which catches one actor moving across identities. Static findings
(escalation paths, over-grants, conflicts) attach by principal and topology
rather than time, because they describe standing risk.

## Remediation

Five runbooks, all reversible except quarantine:

| Runbook | Effect | Risk class |
| --- | --- | --- |
| `narrow_policy` | Remove listed unused actions from a customer-managed policy | medium |
| `detach_policy` | Detach a policy from one identity | medium |
| `add_boundary` | Attach a permissions boundary to cap effective permissions | medium |
| `narrow_trust` | Remove a principal from a role trust policy, breaking a chain | high |
| `quarantine_principal` | Disable a compromised identity (destructive) | high |

Lifecycle: `proposed → approved/rejected → executed → rolled back`. A dry run
re-evaluates the graph on a simulated snapshot and predicts the resulting
escalation-path count and permission delta. Execution enforces
`IAM_SHIELD_MAX_BLAST_RADIUS` (default 25 affected identities) and
`IAM_SHIELD_MAX_ACTIONS_PER_HOUR` (default 10); auto-approval of low-risk
actions is off unless `IAM_SHIELD_AUTO_APPROVE_LOW_RISK` is set. Every
transition writes a `RemediationAudit` row.

Execution targets the local **shadow inventory** (`ShadowChange`): the change is
overlaid on the IAM snapshot, so the fixed escalation path disappears from the
next analysis run and rollback deactivates the row. `settings.aws_backend` names
the target and defaults to `shadow`; a production deployment swaps
`apply_change` in `iamshield/remediation.py` for scoped AWS API calls behind the
same interface, leaving approval, blast-radius and audit controls unchanged.

## Replay fixture and evaluation

`iamshield/seed.py` builds a synthetic, clearly labelled multi-account estate:
4 accounts, 18 principals, 17 policies, 15 resources, 2,225 CloudTrail-style
events over 14 days (starting 2026-11-02) and 5 deploy events. Three labelled
attacks and two benign look-alikes:

- `INC-2026-11-11-contractor-compromise` — self-granted `AdministratorAccess` from an NL VPS plus data exfiltration
- `INC-2026-11-13-service-account-anomaly` — compromised service credentials, enumeration and denied secret access
- `INC-2026-11-14-deploy-role-abuse` — `iam:PassRole` to ProdAdmin with Lambda and EC2 abuse
- `BENIGN-2026-11-12-sre-night-pager` — legitimate on-call response (must stay silent)
- `BENIGN-2026-11-14-bulk-export` — scheduled monthly export, volume spike without novelty

Rebuild the database from scratch at any time:

```bash
python -m iamshield.seed --reset
```

`iamshield/evaluation.py` scores the latest run against those labels with
precision, recall, F1, time-to-detect (15-minute grace window) and alert
compression. Both benign labels are reported individually, so a false positive
cannot hide inside an aggregate. Results are on `/evaluation` and at
`/api/evaluation`.

The current fixture run produces: 2,225 events loaded, 1,199 scored, 77
candidate events, 3 behaviour alerts, 3 incidents, 18 escalation paths, 7
over-grants, 3 conflicts, 22 persisted alerts and 5 remediation proposals in
368 ms (the duration is recorded per run and varies with the machine).

## Configuration

Every setting is an environment variable with a working default.

| Variable | Default | Purpose |
| --- | --- | --- |
| `IAM_SHIELD_DB` | `data/iam_shield.db` | SQLite database path |
| `IAM_SHIELD_SEED` | `20251130` | Fixture random seed (reproducible telemetry) |
| `IAM_SHIELD_REPLAY_DAYS` | `14` | Days of telemetry to generate |
| `IAM_SHIELD_BASELINE_DAYS` | `7` | Baseline window before scoring begins |
| `IAM_SHIELD_ANOMALY_THRESHOLD` | `0.62` | Behaviour alert sensitivity (higher = fewer alerts) |
| `IAM_SHIELD_OVERGRANT_THRESHOLD` | `0.55` | Residual-permission sensitivity |
| `IAM_SHIELD_CORRELATION_WINDOW` | `25` | Minutes an incident stays open for new alerts |
| `IAM_SHIELD_CHANGEPOINT_THRESHOLD` | `4.0` | Step-test threshold for deploy shifts |
| `IAM_SHIELD_AUTO_APPROVE_LOW_RISK` | `false` | Auto-approve low-risk remediation |
| `IAM_SHIELD_MAX_BLAST_RADIUS` | `25` | Maximum identities one action may affect |
| `IAM_SHIELD_MAX_ACTIONS_PER_HOUR` | `10` | Remediation rate limit |
| `IAM_SHIELD_AWS_BACKEND` | `shadow` | Remediation target (`shadow` = local inventory) |
| `IAM_SHIELD_ACTOR` | `soc-analyst@acme.example` | Default approver identity |

## Architecture

```
main.py                  FastAPI app, lifespan seeding, static mount, HEAD→GET
iamshield/
  permissions.py         policy parsing, effective permissions, action catalogue
  models.py              SQLAlchemy models (accounts → actions, audits, ground truth)
  seed.py                replay fixture generator
  pipeline.py            one run: detect → correlate → score → persist
  analysis/
    graph.py             escalation paths, over-grants, conflicts
    anomaly.py           behavioural baseline, event scoring, change points
    correlation.py       alert → incident grouping
    risk.py              explainable composite score
  remediation.py         runbooks, dry run, approval, execution, rollback
  evaluation.py          replay metrics against labels
  web.py                 page routes + JSON API
  web_graph.py           graph view model for rendering
  templates/             Jinja2 pages
  static/                CSS tokens, JS interactions, self-hosted fonts
data/iam_shield.db       SQLite store (created on first run)
```

Data flow: fixture → `AuditEvent` rows → effective-permission snapshot →
detectors → `Alert`/`Incident`/`RiskSnapshot` rows in one immutable
`AnalysisRun` → console and API. Runs accumulate, so history stays auditable and
the dashboard always reads the latest one.

The interface follows the Vault Cinema direction: near-black stage, coral accent,
2 px corners, serif numerals over mono data, scroll reveals, score count-ups and
a click-driven path replay. Motion is suppressed under
`prefers-reduced-motion`, and every page has a working URL from phone to desktop.

## Tests

```bash
python3 -m pytest tests -q
python3 -m compileall -q iamshield main.py
```

There is no separate build or type-check step: FastAPI and Jinja2 render at
runtime, and the project has no mypy or ruff configuration.

## Limitations

- The fixture is synthetic and labelled as such. Nothing here is presented as
  production telemetry, and detection quality is only meaningful on this
  replay — not a claim about a real estate.
- Remediation executes against the shadow inventory, not a live AWS account.
  Pointing `apply_change` at real APIs is a deliberate, separate change.
- Alert precision on `/evaluation` is computed over the alerts of the latest run
  (`iamshield/evaluation.py`), so a run that persists more low-grade alerts will
  read lower even when the number of true positives is unchanged.
- Single-process SQLite; concurrent writes are not supported.
