"""The remediation procedure lives in a Devin Playbook, not in this codebase.

Security engineers iterate on the procedure in the Devin UI / Playbooks API;
the orchestrator only ever attaches `playbook_id` to sessions. On startup
Sentinel ensures the playbook exists (idempotent by title) unless an explicit
DEVIN_PLAYBOOK_ID is configured.
"""
from . import http, store
from .config import settings

PLAYBOOK_BODY = """## Overview
Remediate a single dependency-vulnerability GitHub issue in apache/superset (or a fork).
The session prompt supplies the issue number, title, and body.

## Procedure
1. Read the issue. Work ONLY on this finding — no drive-by refactors.
2. Follow the repository's dependency conventions:
   - Python: pins are compiled. Update the source of truth (pyproject.toml /
     requirements/base.in) and regenerate with
     `uv pip compile pyproject.toml requirements/base.in -o requirements/base.txt`.
     Never hand-edit compiled pins.
   - npm workspaces (superset-frontend, superset-websocket, superset-embedded-sdk):
     prefer `npm audit fix` or a lockfile `overrides` entry scoped to the affected
     workspace only.
3. Verify: install the updated dependencies and run the most relevant targeted tests
   (e.g. auth/JWT tests for pyjwt). Record exactly what you ran.
4. Open a PR against the default branch titled `fix(deps): <short description>`.
   The PR description MUST include `Fixes #<issue>`, the advisory IDs, and test evidence.

## Forbidden actions
- Do not bump a major version. If the fix requires one, stop and report outcome=blocked.
- Do not modify CI config, unrelated dependencies, or application code beyond what the
  upgrade strictly requires.

## Output
Report via the structured output schema: outcome (fixed|partial|blocked|not_applicable),
pr_url, summary, tests_run, risk_notes.
"""


async def ensure_playbook() -> str | None:
    """Returns the playbook_id to attach to sessions, or None in simulate mode."""
    if settings.SIMULATE:
        return None
    if settings.DEVIN_PLAYBOOK_ID:
        return settings.DEVIN_PLAYBOOK_ID
    cached = await store.kv_get("playbook_id")
    if cached:
        return cached
    base = f"{settings.DEVIN_API_BASE}/v3/organizations/{settings.DEVIN_ORG_ID}"
    headers = {"Authorization": f"Bearer {settings.DEVIN_API_KEY}"}
    r = await http.request("GET", f"{base}/playbooks", headers=headers, raise_for_status=False)
    if r.status_code == 200:
        items = r.json() if isinstance(r.json(), list) else r.json().get("items", r.json().get("playbooks", []))
        for p in items:
            if p.get("title") == settings.PLAYBOOK_TITLE:
                await store.kv_set("playbook_id", p["playbook_id"])
                return p["playbook_id"]
    r = await http.request("POST", f"{base}/playbooks", headers=headers,
                           json={"title": settings.PLAYBOOK_TITLE, "body": PLAYBOOK_BODY})
    pid = r.json()["playbook_id"]
    await store.kv_set("playbook_id", pid)
    await store.log_event("playbook.created", playbook_id=pid)
    return pid
