# CLAUDE.md — Devin Sentinel

## What this project is

A take-home challenge for the **Deployed Engineer** role at **Cognition** (the company behind Devin). The deliverable is an event-driven automation that uses the Devin API to remediate dependency vulnerabilities in a fork of [apache/superset](https://github.com/apache/superset), presented as a pitch to a VP of Engineering + senior ICs.

### Deliverables checklist

- [x] Working system: `devin-sentinel` repo (this repo)
- [x] Forked Superset repo with filed issues (user must create; see "Submission runbook" below)
- [ ] 5-minute Loom video (script ready in `docs/ISSUES_AND_LOOM.md`)

## Architecture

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

### Pipeline stages

1. **Detect** — Webhooks from GitHub security features are the primary event source. Dependabot REST API backfills on startup (webhooks don't fire for pre-existing alerts). `SCANNER_MODE=auto` falls back to local pip-audit/npm-audit if the Dependabot API returns 403/404 (which happens on forks by default).
2. **Triage** — Conservative policy in `alerts.py:_same_major()`: auto-fix only when the vulnerable range has an explicit lower bound AND all version numbers in the range share the patched version's major. Open-ended ranges like `< 3.1.3` are treated as hidden major bumps → routed to humans. Code-scanning alerts default to human triage (configurable).
3. **File** — Deduped GitHub issues via fingerprint (`sha256(ecosystem:package:advisories)`). Fingerprint embedded in issue body as HTML comment for search-based dedupe. Auto-fixable → `devin-fix` label; human-triage → `needs-human-triage` label.
4. **Dispatch** — `devin-fix` label (via webhook or scanner direct-fire) creates a Devin session with: org playbook attached (`playbook_id`), ACU budget (`max_acu_limit`), structured output schema. Concurrency-capped with a persisted SQLite queue that drains on each poll.
5. **Review (multi-agent)** — `pull_request: opened` webhook triggers Devin Review via `POST /pr-reviews`. `synchronize` (new commits) re-triggers. Review status polled and surfaced on issue + dashboard.
6. **Close** — `pull_request: closed (merged)` → run state `merged`. `dependabot_alert: fixed` → auto-closes the tracking issue.

### Key design decisions

- **GitHub is the detector, queue, and audit trail.** No second pane of glass. Every Devin transition is an issue comment + label change.
- **The remediation procedure lives in a Devin Playbook, not in this codebase.** `playbook.py` idempotently creates it; security engineers iterate in Devin's UI without redeploying the orchestrator.
- **Structured output over log scraping.** Sessions created with a JSON schema; metrics derived from the API contract.
- **Fully async.** `httpx` + `aiosqlite` + `asyncio` loop tasks (no thread pools). Shared retry/backoff in `http.py`.
- **Fail-closed HMAC.** Missing secret outside SIMULATE/DRY_RUN → 503; missing signature → 401.
- **Delivery-ID idempotency.** `X-GitHub-Delivery` tracked in a `deliveries` table; replays are no-ops.
- **Persisted dispatch queue.** Work deferred by `MAX_CONCURRENT_SESSIONS` survives restarts.

## File layout

```
sentinel/
  config.py         – env-driven settings (reads at import time; tests must set env BEFORE importing)
  http.py           – shared httpx.AsyncClient with retry/exponential backoff
  alerts.py         – dependabot/code-scanning/legacy payloads → Finding dicts + triage policy
  scanner.py        – local pip-audit/npm-audit fallback (subprocess, runs in asyncio.to_thread)
  github_client.py  – async: issues, labels, comments, Dependabot REST backfill
  devin_client.py   – async Devin v3: sessions, messages, pr-reviews + SimulatedDevinClient
  playbook.py       – ensures org Playbook exists (idempotent by title)
  orchestrator.py   – sync_findings, file_finding, dispatch, poll, handle_pr_event
  store.py          – aiosqlite: findings, runs, queue, deliveries, kv, events, metrics()
  dashboard.py      – single-file HTML string (DASHBOARD_HTML), polls /api/metrics
  main.py           – FastAPI app: webhook router (5 event types), asyncio loops, API endpoints
tests/
  conftest.py       – sets env vars (SIMULATE=true, SIM_FAIL_RATE=0, etc.) before any import
  test_triage.py    – triage policy unit tests (the trust boundary)
  test_webhook.py   – HMAC rejection, delivery dedupe, full alert→session→PR→merge lifecycle
scripts/
  demo_webhook.sh           – simulate issues-labeled webhook
  demo_dependabot_alert.sh  – simulate dependabot_alert webhook (pyjwt-shaped)
  demo_pr_merged.sh         – simulate pull_request merged webhook
docs/
  ISSUES_AND_LOOM.md  – expected issue set from Superset audit + timed 5-min Loom script
```

## Commands

```bash
# Run tests (9 tests, deterministic, ~0.7s)
python -m pytest tests -q

# Run in simulation mode (no API keys needed)
SIMULATE=true DRY_RUN=true SCANNER_MODE=local TARGET_REPO=apache/superset \
  DB_PATH=/tmp/data/sentinel.db WEBHOOK_SECRET=change-me SYNC_ON_STARTUP=true \
  uvicorn sentinel.main:app --port 8000

# Docker
docker compose build
SIMULATE=true DRY_RUN=true docker compose up

# Demo scripts (against a running instance)
./scripts/demo_dependabot_alert.sh
./scripts/demo_webhook.sh 7
./scripts/demo_pr_merged.sh <pr_url>
```

## Devin API contracts (v3, verified against live docs June 2026)

All endpoints scoped to `/v3/organizations/{org_id}/...`. Auth: `Bearer cog_...` (service user).

### Sessions

- **Create:** `POST /sessions` — body includes `prompt`, `title`, `tags`, `repos`, `max_acu_limit`, `structured_output_schema`, `playbook_id` (optional). Returns `{session_id, url, status}`.
- **Poll:** `GET /sessions/{id}` — returns `{status, status_detail, pull_requests, acus_consumed, structured_output}`. `status_detail` values: `working`, `waiting_for_user`, `finished`. `status` values include `running`, `exit`, `error`.
- **Nudge:** `POST /sessions/{id}/messages` — `{message: "..."}`.

### PR Reviews

- **Trigger:** `POST /pr-reviews` — `{pr_url: "https://github.com/owner/repo/pull/N"}`. Returns `{status, pr_number, commit_sha}`. Status: `pending → running → completed | errored`.
- **Poll:** `GET /pr-reviews?pr_url=...` — same shape. 404 if no review for that commit.
- **Permission:** service user needs `UseReviewManual`.

### Playbooks

- **Create:** `POST /playbooks` — `{title, body, macro?}`. Returns `{playbook_id, ...}`.
- **List:** `GET /playbooks` — array of playbook objects.
- **Permission:** `ManageAccountPlaybooks`.

### Service user permissions needed

`ManageOrgSessions`, `ManageAccountPlaybooks`, `UseReviewManual`

## Superset repo state (audited June 2026, commit c0e78f3)

### Findings from the real scan

**Auto-fixable (→ devin-fix, 7 issues):**
1. `pyjwt 2.12.0` — 5 PYSEC advisories, fix `2.13.0` (same-major ✓). **Flagship demo issue.**
2–7. npm moderate vulns in `superset-websocket` and `superset-embedded-sdk`: `@babel/helpers`, `@babel/runtime`, `brace-expansion` (ReDoS), `ajv` (prototype pollution). Fix available via npm audit fix.

**Human triage (→ needs-human-triage, 3 issues):**
8. `flask 2.3.3` — CVE-2026-27205, fix 3.1.3. **Major bump** constrained by flask-appbuilder. This is the triage-policy selling point.
9. `paramiko 3.5.1` — CVE-2026-44405. **No fixed release.** Nothing to upgrade to.
10. `eslint-plugin-i18n-strings` (critical) — local `file:` package name-colliding with an npm advisory. **False positive** that needs a human.

### Superset dependency conventions (critical for the Playbook)

- Python pins are **compiled**: source of truth is `pyproject.toml` / `requirements/base.in`. Regenerate with `uv pip compile pyproject.toml requirements/base.in -o requirements/base.txt`. **Never hand-edit `base.txt`.**
- npm: Superset is a monorepo with workspaces: `superset-frontend`, `superset-websocket`, `superset-embedded-sdk`. Scope fixes to the affected workspace.
- Python requires `>=3.10`.
- SQLAlchemy is still on 1.4.54 (legacy — don't touch).

## Known risks and gotchas

### Not yet validated against a real Devin org

The Devin v3 API contracts are verified from docs, and the simulator covers the full lifecycle. But no real Devin session has been executed for this project. Possible failure modes:
- Service user creation may differ across Devin org tiers. If v3 service users aren't available, a **v1 API compatibility layer** would need to be added (the v1 API uses a different auth model).
- The playbook auto-creation (`POST /playbooks`) hasn't been tested against a live org. If the list endpoint returns a different shape than expected, `playbook.py` may fail to detect an existing playbook.
- Devin may not follow the `uv pip compile` workflow from the playbook on first attempt. **Expect to iterate on the playbook text in the Devin UI** — mention this iteration in the Loom video as a feature, not a bug.

### Triage heuristic edge case (caught and fixed)

The original `_same_major()` implementation would have approved patching a 2.x install to 3.1.3 when the vulnerable range was open-ended (`< 3.1.3`). Fixed by requiring an explicit lower bound (`>=`) AND all range majors matching the patch major. This is covered in `test_triage.py::test_open_ended_range_is_hidden_major_bump`.

### Simulator failure rate

`SimulatedDevinClient` has a configurable `SIM_FAIL_RATE` (env var, default 0.15 = 15% chance a session gets stuck). Tests pin this to 0 via `conftest.py` for determinism. If tests become flaky, check that `SIM_FAIL_RATE=0` is set before imports.

### Config reads env at import time

`sentinel/config.py` instantiates `Settings()` at module scope. Tests must set env vars in `conftest.py` **before** any sentinel module is imported. This is the `conftest.py` pattern — don't refactor it to use fixtures without understanding this constraint.

### Dashboard is server-rendered HTML, not React

`dashboard.py` is a raw HTML string with inline JS that polls `/api/metrics`. No build step. The funnel visualization is the signature design element. If you modify the dashboard, keep the raw-HTML approach — introducing a frontend build would be scope creep for this challenge.

### Fork-specific Dependabot gotcha

GitHub disables Dependabot alerts on forks by default. Must be enabled manually in fork Settings → Code Security. `SCANNER_MODE=auto` detects the disabled state (Dependabot REST API returns 403/404) and falls back to local scanning. This is by design and mentioned in the README, but if the fork's Dependabot is off during the demo and `SCANNER_MODE=webhook`, findings will be zero and the dashboard will be empty.

## Submission runbook

### Phase 1 — Repos

1. Push this repo to GitHub as `devin-sentinel`.
2. Fork `apache/superset`. Enable Issues and Dependabot alerts in the fork's settings.

### Phase 2 — Credentials

3. GitHub fine-grained PAT on the fork: Issues RW, Pull requests R, Dependabot alerts R.
4. Devin service user with `ManageOrgSessions`, `ManageAccountPlaybooks`, `UseReviewManual`. Sanity-check: `curl -H "Authorization: Bearer $KEY" https://api.devin.ai/v3/organizations/$ORG/self`.
5. Install Devin's GitHub integration on the fork.

### Phase 3 — Deploy + webhook

6. Fill `.env`, `docker compose up -d`. Dashboard at `localhost:8000` should populate findings.
7. GitHub webhook on fork → smee/ngrok → `/webhook/github`. Events: Dependabot alerts, Code scanning alerts, Issues, Pull requests.

### Phase 4 — Dress rehearsal

8. Set `MAX_CONCURRENT_SESSIONS=1`. Let pyjwt dispatch first.
9. Watch the real session. Confirm playbook auto-created. Confirm `uv pip compile` workflow. If Devin hand-edits `base.txt`, sharpen the playbook in the Devin UI (mention this iteration in the video).
10. Confirm PR triggers Devin Review. Merge PR. Watch `merged` count tick on dashboard.

### Phase 5 — Record + submit

11. Record from `docs/ISSUES_AND_LOOM.md` script. Pre-stage tabs: dashboard, fork issues, issue thread (comment trail), Devin session, PR with review comments, `devin_client.py` scrolled to `STRUCTURED_OUTPUT_SCHEMA`.
12. Submit: solution repo link, fork link (leave human-triage issues open), Loom link.

## Style and conventions

- Python 3.12+, fully async (`httpx`, `aiosqlite`, `asyncio`).
- No thread pools or blocking I/O on the event loop. Scanner subprocess calls wrapped in `asyncio.to_thread`.
- `http.py` is the single outbound HTTP layer — all modules use it (retry, backoff baked in).
- Type hints throughout, `dict` over dataclasses for simplicity (findings, runs are dicts).
- Tests use `FastAPI.TestClient` (sync wrapper) with `asyncio.run()` for async orchestrator calls.
- No linter config committed; code passes `ruff check` with minimal noqa annotations (`BLE001` for broad exception catches in orchestrator — intentional, these are background-task error boundaries).
