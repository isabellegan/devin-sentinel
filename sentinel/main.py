"""FastAPI entrypoint — fully async, webhook-native.

Webhook events handled at POST /webhook/github (HMAC, fail-closed):
  dependabot_alert / repository_vulnerability_alert  -> finding -> issue -> dispatch
  code_scanning_alert                                -> finding -> issue (human triage by default)
  issues (labeled devin-fix)                         -> dispatch (the human override)
  pull_request (opened/synchronize)                  -> Devin Review (second agent)
  pull_request (closed & merged)                     -> run marked 'merged'
  pull_request_review (changes_requested)            -> self-healing rework loop

Loops (asyncio tasks, no thread schedulers):
  poll   every POLL_INTERVAL_SEC — sessions, reviews, queue drain
  sync   every SYNC_INTERVAL_MIN — Dependabot backfill / local fallback
"""
import asyncio
import hashlib
import hmac
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import github_client as gh, http, orchestrator, store
from .config import settings
from .dashboard import DASHBOARD_HTML

_tasks: list[asyncio.Task] = []


async def _loop(fn, interval: float, name: str):
    while True:
        try:
            await fn()
        except Exception as e:  # noqa: BLE001
            await store.log_event(f"{name}.loop_error", error=str(e)[:300])
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await store.db()
    if not settings.DRY_RUN and settings.GITHUB_TOKEN:
        try:
            await gh.ensure_labels()
        except Exception as e:  # noqa: BLE001
            await store.log_event("startup.label_warning", error=str(e)[:200])
    _tasks.append(asyncio.create_task(
        _loop(orchestrator.poll, settings.POLL_INTERVAL_SEC, "poll")))
    if settings.SYNC_ON_STARTUP:
        _tasks.append(asyncio.create_task(
            _loop(orchestrator.sync_findings, settings.SYNC_INTERVAL_MIN * 60, "sync")))
    await store.log_event("startup", simulate=settings.SIMULATE, dry_run=settings.DRY_RUN,
                          scanner_mode=settings.SCANNER_MODE, repo=settings.TARGET_REPO)
    yield
    for t in _tasks:
        t.cancel()
    await http.close()
    await store.close()


app = FastAPI(title="Devin Sentinel", lifespan=lifespan)


def _verify_signature(body: bytes, signature: str | None):
    if not settings.WEBHOOK_SECRET:
        if settings.SIMULATE or settings.DRY_RUN:
            return  # demo modes may run without a secret
        raise HTTPException(503, "WEBHOOK_SECRET not configured — refusing unauthenticated events")
    if not signature:
        raise HTTPException(401, "missing signature")
    expected = "sha256=" + hmac.new(settings.WEBHOOK_SECRET.encode(), body,
                                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "bad signature")


@app.post("/webhook/github")
async def github_webhook(request: Request,
                         x_hub_signature_256: str | None = Header(None),
                         x_github_event: str | None = Header(None),
                         x_github_delivery: str | None = Header(None)):
    body = await request.body()
    _verify_signature(body, x_hub_signature_256)
    if await store.seen_delivery(x_github_delivery or ""):
        return {"ok": True, "duplicate_delivery": x_github_delivery}
    payload = await request.json()
    action = payload.get("action")

    if x_github_event in ("dependabot_alert", "repository_vulnerability_alert"):
        from . import alerts
        raw = payload.get("alert", {})
        finding = (alerts.from_dependabot(raw) if x_github_event == "dependabot_alert"
                   else alerts.from_legacy_vulnerability(raw))
        if action in ("created", "reintroduced", "create", "reopened"):
            await store.log_event("webhook.alert", source=x_github_event,
                                  package=finding["package"], action=action)
            asyncio.create_task(orchestrator.file_finding(finding))
            return {"ok": True, "finding": finding["fingerprint"]}
        if action in ("fixed", "resolve", "dismissed", "dismiss", "auto_dismissed"):
            asyncio.create_task(orchestrator.resolve_finding_by_fingerprint(
                finding["fingerprint"], "fixed" if action in ("fixed", "resolve") else "dismissed"))
            return {"ok": True, "resolved": finding["fingerprint"]}
        return {"ok": True, "ignored": action}

    if x_github_event == "code_scanning_alert":
        if action in ("created", "appeared_in_branch", "reopened"):
            from . import alerts
            finding = alerts.from_code_scanning(payload.get("alert", {}))
            await store.log_event("webhook.code_scanning", rule=finding["package"], action=action)
            asyncio.create_task(orchestrator.file_finding(finding))
            return {"ok": True, "finding": finding["fingerprint"]}
        return {"ok": True, "ignored": action}

    if x_github_event == "issues":
        issue = payload.get("issue", {})
        labels = {label["name"] for label in issue.get("labels", [])}
        labeled = payload.get("label", {}).get("name")
        if ((action == "labeled" and labeled == settings.LABEL_TRIGGER)
                or (action == "opened" and settings.LABEL_TRIGGER in labels)):
            await store.log_event("webhook.issue_trigger", issue=issue.get("number"), action=action)
            asyncio.create_task(orchestrator.dispatch(issue["number"]))
            return {"ok": True, "dispatched": issue["number"]}
        return {"ok": True, "ignored": action}

    if x_github_event == "pull_request":
        asyncio.create_task(orchestrator.handle_pr_event(action, payload.get("pull_request", {})))
        return {"ok": True, "pr_event": action}

    if x_github_event == "pull_request_review":
        review = payload.get("review", {})
        if action == "submitted" and (review.get("state") or "").lower() == "changes_requested":
            await store.log_event("webhook.pr_review", action=action, state=review.get("state"))
            asyncio.create_task(orchestrator.handle_native_review(
                payload.get("pull_request", {}), review))
            return {"ok": True, "self_heal": "triggered"}
        return {"ok": True, "ignored": action}

    return {"ok": True, "ignored_event": x_github_event}


@app.post("/api/scan")
async def manual_scan():
    asyncio.create_task(orchestrator.sync_findings())
    return {"ok": True, "sync": "started"}


@app.post("/api/dispatch/{issue_number}")
async def manual_dispatch(issue_number: int):
    asyncio.create_task(orchestrator.dispatch(issue_number))
    return {"ok": True, "dispatching": issue_number}


@app.get("/api/metrics")
async def metrics():
    return JSONResponse(await store.metrics())


@app.get("/api/runs")
async def runs():
    return JSONResponse(await store.all_runs())


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return DASHBOARD_HTML.replace("__REPO__", settings.TARGET_REPO or "(no repo configured)")
