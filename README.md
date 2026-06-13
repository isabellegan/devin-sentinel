# Devin Sentinel

**Webhook-native vulnerability remediation for Apache Superset, with Devin as the engineer of record — and a second Devin reviewing its work.**

Sentinel closes the loop that most security tooling leaves open. GitHub already detects
vulnerable dependencies (Dependabot) and vulnerable code (code scanning); what's missing
is the engineer who stops feature work, learns the repo's conventions, upgrades, tests,
and opens a PR. Sentinel makes the alert itself that engineer's dispatch:

```
 GitHub-native detection            Sentinel (this service)                 Devin (v3 API)
┌──────────────────────┐  webhook  ┌──────────────────────────┐  session  ┌──────────────┐
│ dependabot_alert     │ ────────▶ │ normalize → triage →     │ ────────▶ │ remediation  │
│ code_scanning_alert  │           │ issue → dispatch         │  playbook │ session      │
│ issues (devin-fix)   │           │                          │  attached │      │ PR    │
│ pull_request         │ ────────▶ │ PR opened → 2nd agent ───┼─────────▶ │ Devin Review │
└──────────────────────┘           │ PR merged → remediated   │ pr-reviews│ (reviewer)   │
        ▲                          └────────────┬─────────────┘           └──────────────┘
        │ REST backfill on startup              │
        │ (webhooks only fire for NEW alerts)   ▼
        └── local pip-audit/npm audit     SQLite event log → dashboard
            fallback for forks            (funnel, success rate, merge rate, ACU spend)
```

## The pipeline

1. **Detect (webhook-native).** GitHub's own security tooling is the event source:
   `dependabot_alert` and `code_scanning_alert` webhooks arrive the instant GitHub finds
   something — no compute spent cloning and scanning. Two real-world gaps are handled
   rather than hand-waved:
   - **Cold start:** webhooks only fire for *new* alerts, so startup backfills existing
     ones via the Dependabot REST API.
   - **Forks:** Dependabot alerts are disabled on forks by default. `SCANNER_MODE=auto`
     detects this (403/404 from the alerts API) and falls back to a built-in
     pip-audit/npm-audit scanner so the system never silently reports zero findings.
2. **Triage (policy, not vibes).** Each finding is classified:
   - **auto-fixable** → labeled `devin-fix`: a patched release exists *and* the
     vulnerable range provably stays within one major version (e.g.
     `pyjwt >= 2.0, < 2.13.0` → `2.13.0`). Open-ended ranges like `< 3.1.3` are treated
     as major-bump-ambiguous and go to a human — Flask 2→3 in Superset would ripple
     through flask-appbuilder, and that's an architectural decision, not a bot's.
   - **needs-human-triage** → no patch published (paramiko), ambiguous range,
     or any code-scanning alert (configurable via `AUTOFIX_CODE_SCANNING`).
3. **Dispatch.** Auto-fixable findings (or *any* issue a human labels `devin-fix`)
   create a Devin session with the org **Playbook** attached (`playbook_id`), an ACU
   budget (`max_acu_limit`), and a **structured output schema** so the result comes back
   as data: `{outcome, pr_url, tests_run, risk_notes}`.
4. **Review (multi-agent).** The `pull_request: opened` webhook triggers a **Devin
   Review** (`POST /pr-reviews`) on the PR the first session opened — a second agent
   verifies the change before any human looks at it. New commits (`synchronize`)
   re-trigger the review on the new head.
5. **Close the loop.** `pull_request: closed (merged)` marks the run **merged** — the
   metric that matters. A `dependabot_alert: fixed` event auto-closes the tracking issue.
6. **Observe.** Dashboard at `/`: findings → issues → sessions → PRs → reviewed → merged,
   success rate, average minutes to done, queue depth, total ACU spend.

## The remediation procedure lives in a Playbook, not in this codebase

On startup Sentinel ensures an org-level playbook (*"Superset Dependency Remediation"*)
exists via the Playbooks API and attaches its ID to every session. Security engineers
iterate on the procedure (the `uv pip compile` workflow, forbidden actions, test
requirements) in Devin directly — no orchestrator redeploy. Set `DEVIN_PLAYBOOK_ID` to
pin an existing one. The session prompt itself carries only the issue context.

## Quick start — simulation (no keys needed)

```bash
cp .env.example .env
docker compose build
SIMULATE=true DRY_RUN=true SCANNER_MODE=local docker compose up
```

Then exercise every event path:

```bash
open http://localhost:8000                      # dashboard (startup scan finds Superset's real vulns)
./scripts/demo_dependabot_alert.sh              # GitHub finds a vuln → finding filed
./scripts/demo_webhook.sh 7                     # human labels issue #7 devin-fix → session
# wait ~15s for the simulated session to open a PR and Devin Review to complete, then:
./scripts/demo_pr_merged.sh <pr_url_from_dashboard>   # merge event → "remediated"
```

`SIMULATE=true` swaps the Devin client for a state machine mimicking the full session
*and review* lifecycle (including the stuck-session/nudge path). `DRY_RUN=true` never
writes to GitHub. Dashboard, metrics, queue, and event log are fully live.

## Real mode — setup checklist

1. **Fork** `apache/superset`; set `TARGET_REPO`. In the fork's *Settings → Code security*,
   enable **Dependabot alerts** (and optionally CodeQL).
2. **GitHub fine-grained PAT** on the fork — Issues: RW, Pull requests: R, Dependabot
   alerts: R → `GITHUB_TOKEN`.
3. **Devin service user** with `ManageOrgSessions`, `ManageAccountPlaybooks`,
   `UseReviewManual` → `DEVIN_API_KEY` (`cog_…`) + `DEVIN_ORG_ID`.
4. **Devin ↔ GitHub:** install Devin's GitHub integration on the fork so sessions can
   clone and push.
5. **Webhook** on the fork → `https://<host>/webhook/github`, content type JSON,
   secret = `WEBHOOK_SECRET`, events: *Dependabot alerts, Code scanning alerts, Issues,
   Pull requests*. Local demo: `npx smee -u https://smee.io/<ch> -t http://localhost:8000/webhook/github`.
6. `docker compose up -d`

## API

| Endpoint | Purpose |
|---|---|
| `POST /webhook/github` | All GitHub events (HMAC, fail-closed, delivery-ID idempotent) |
| `POST /api/scan` | Force a backfill/scan now |
| `POST /api/dispatch/{issue}` | Manually dispatch an issue to Devin |
| `GET /api/metrics` | Observability JSON (drives the dashboard) |
| `GET /api/runs` | All runs: state, PR, review status, ACUs, session link |
| `GET /` | Dashboard · `GET /healthz` liveness |

## Design decisions (the "how" for senior ICs)

- **GitHub is the detector, the queue, and the audit trail.** Detection rides GitHub's
  own security features; routing is a label; every Devin transition is an issue comment.
  Humans intervene with tools they already use.
- **Conservative triage by construction.** Devin only auto-receives provably same-major
  upgrades with a published fix. Ambiguity — including open-ended vulnerable ranges that
  hide major bumps — goes to a human. This is what makes the system trustable on day one.
- **The API contract is the integration.** `structured_output_schema` in,
  `structured_output` + `pull_requests` + `acus_consumed` out, mapped straight into the
  SQLite event log that powers the dashboard. No log scraping, no screen-reading.
- **Two agents, one trust boundary.** The remediation session writes; Devin Review reads
  and critiques; a human merges. Reviews re-trigger on every new head commit.
- **Production hygiene throughout.** Fully async I/O (`httpx` + `aiosqlite`, asyncio
  loops — no thread pools blocking the event loop under webhook bursts); fail-closed
  HMAC verification; `X-GitHub-Delivery` idempotency; a *persisted* dispatch queue so
  work deferred by `MAX_CONCURRENT_SESSIONS` survives restarts; retry with exponential
  backoff on every outbound call; per-session ACU and wall-clock budgets;
  one-nudge-then-escalate on stuck sessions.

## Testing

```bash
pip install -r requirements.txt pytest && python -m pytest tests -q
```
Covers the triage policy (including the open-ended-range/hidden-major-bump case),
webhook HMAC rejection, delivery-ID idempotency, and a full simulated
alert → session → PR → merge lifecycle against the real ASGI app.

## Repository layout

```
sentinel/
  config.py        env-driven settings & guardrails
  http.py          shared async HTTP client with retry/backoff
  alerts.py        dependabot/code-scanning payloads → findings + triage policy
  scanner.py       local pip-audit/npm-audit fallback (forks, offline demos)
  github_client.py issues, labels, comments, Dependabot REST backfill
  devin_client.py  Devin v3: sessions, messages, playbooks attach, PR reviews (+simulator)
  playbook.py      ensures the org Playbook exists; the procedure lives in Devin
  orchestrator.py  file → dispatch → poll → review → merge state machine
  store.py         aiosqlite: findings, runs, queue, deliveries, events, metrics
  dashboard.py     single-file console UI
  main.py          FastAPI app: webhook router, asyncio loops
```

## Extending in a real engagement

- Plug in the customer's scanners (Snyk, Wiz, Trivy) as additional webhook sources —
  `alerts.py` is the only file that grows.
- Gate auto-merge on green CI + clean Devin Review for the lowest-risk class.
- Slack escalation for `devin-blocked`; weekly digest from `/api/metrics`.
- Track post-merge revert rate to report *durable* remediation, not PR count.
- Scale out: the service is stateless above SQLite — swap in Postgres and run N replicas
  behind the webhook endpoint.
