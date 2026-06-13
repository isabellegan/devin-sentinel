# Issues to expect in your Superset fork

Sentinel files these automatically on the first scan (verified against
`apache/superset@master`, June 9 2026, commit `c0e78f3`). Listed here so you know what
"correct" looks like and can talk to each one in the video.

## Routed to Devin (`devin-fix`) — 7 issues

1. **[deps][python] pyjwt 2.12.0: 5 advisories** — PYSEC-2026-175/176/177/178/179,
   fix `2.13.0`. The flagship demo issue: clean minor bump, security-critical library
   (JWT auth), targeted tests exist (`tests/**/security*`, auth tests). Devin must update
   `requirements/base.in`/`pyproject.toml` and regenerate `base.txt` via
   `uv pip compile` — a convention a naive bot would get wrong.
2. **[deps][npm] superset-websocket: @babel/helpers (moderate)** — fix available via
   `npm audit fix`.
3. **[deps][npm] superset-websocket: brace-expansion (moderate)** — ReDoS, fix available.
4. **[deps][npm] superset-embedded-sdk: @babel/helpers (moderate)**
5. **[deps][npm] superset-embedded-sdk: @babel/runtime (moderate)**
6. **[deps][npm] superset-embedded-sdk: ajv (moderate)** — prototype-pollution range.
7. **[deps][npm] superset-embedded-sdk: brace-expansion (moderate)**

## Routed to humans (`needs-human-triage`) — 3 issues

8. **[deps][python] flask 2.3.3 — CVE-2026-27205, fix 3.1.3.** Major version bump;
   Superset's Flask pin is constrained by flask-appbuilder. Auto-merging this would be
   malpractice — the system knowing that is the selling point.
9. **[deps][python] paramiko 3.5.1 — CVE-2026-44405.** No fixed release published yet.
   Nothing to upgrade to; track and re-scan.
10. **[deps][npm] superset-frontend: eslint-plugin-i18n-strings (critical).** A *local*
    `file:` package whose name collides with a flagged npm advisory — a
    dependency-confusion-shaped false positive that needs a human eyeball (and ideally an
    npm `overrides`/scope decision), not an automated bump.

To demo the human-in-the-loop path live: relabel issue #1 (or any issue you write by hand,
e.g. a small code-quality fix) with `devin-fix` and watch the webhook dispatch in real time.

---

# Loom script (5:00)

**0:00–0:50 — WHAT (frame it as orchestrating a high-stakes workflow safely).**
"Superset's lockfiles today: pyjwt with five published advisories and a clean patch;
Flask with a CVE whose only fix is a *major* bump that ripples through flask-appbuilder;
paramiko with no fix released at all. Three findings, three different correct responses —
and that's the actual problem. Detection is solved; GitHub already does it. What's
unsolved is safely deciding *who acts* on each finding and *proving* the action worked.
Sentinel is that decision layer, with Devin as the engineer of record." *(Dashboard
funnel on screen. Point at the triage split immediately — lead with the Flask exception.)*

**0:50–2:50 — HOW (skip the FastAPI boilerplate; show the contracts).**
- Live: enable a Dependabot alert / fire the webhook → finding normalized → issue filed
  with `devin-fix` or `needs-human-triage`. One sentence on the triage rule: "auto-fix
  only when the vulnerable range provably stays inside one major — open-ended ranges
  like `< 3.1.3` are treated as hidden major bumps and routed to humans."
- Show `devin_client.py`: the session payload — `playbook_id` (the procedure lives in a
  Devin Playbook the security team owns, not in my code), `max_acu_limit` (cost is
  config), and `structured_output_schema`. Then show `store.py`/the event log: Devin's
  JSON `structured_output` mapping directly into the rows that power this dashboard.
  "No log scraping. The API contract *is* the integration."
- PR opens → `pull_request` webhook → second agent: Devin Review triggered via the
  pr-reviews API. Show the review comments landing on the PR before any human looks.
- **The closing beat — self-healing (run the sim with `SIM_REVIEW_CHANGES=1`).** "Watch
  what happens when the reviewer *isn't* happy." The review returns `request_changes`;
  Sentinel doesn't page anyone — it POSTs the review's comments straight back into the
  original session (`/messages`) and the run flips to **`revising`** on the dashboard.
  Devin reworks, pushes, the review re-runs, and it approves — two agents resolving their
  own disagreement. "This is the difference between brittle automation that halts at the
  first failure and an actor-critic loop. And it only works because Devin is a *stateful*
  primitive — I'm holding the `session_id` for the whole ticket and reopening that exact
  context, not firing one-shot tasks. The loop is bounded: after `MAX_REVIEW_REVISIONS`
  it escalates to a human, fail-safe."

**2:50–3:40 — OBSERVABILITY ("how do I know it's working?").**
Walk the funnel: findings → issues → sessions → PRs → *Devin-reviewed* → **merged**,
with the "self-heal rework rounds" KPI showing how often the agents corrected each other
before a human was needed.
"Merged is the number I report — a PR that never merges remediated nothing." Success
rate over terminal sessions, minutes-to-done, queue depth (the concurrency guardrail is
visible, not hidden), and total ACUs — so every remediated CVE has a dollar figure next
to it. Blocked sessions escalate with a label and a session link; nothing silently spins.

**3:40–4:30 — WHY DEVIN.** "This isn't `npm audit fix` in CI. The pyjwt fix required
following Superset's compiled-requirements workflow and running the right auth tests.
And the architecture is only *possible* because Devin is a primitive with an API
contract: I can attach an org playbook, cap its budget, demand structured output, point
a second Devin at the first one's PR, feed that review's verdict back into the maker, and
nudge a stuck session programmatically. The orchestrator is thin on purpose — Devin is
the engine, not a helper."

**4:30–5:00 — WHEN.** "Everything you saw is already webhook-native, so scaling is
additive: point the customer's Snyk/Wiz webhooks at the same endpoint — `alerts.py` is
the only file that grows. Gate auto-merge on green CI plus a clean Devin Review for the
lowest-risk class. Swap SQLite for Postgres and run replicas. Same loop, from one fork
to the whole org."
