"""Orchestrator — the async control loop between GitHub-native security events and Devin.

Detection (SCANNER_MODE):
  webhook  dependabot_alert / code_scanning_alert webhooks are the live event
           source; the Dependabot REST API backfills pre-existing alerts on
           startup (webhooks only fire for NEW alerts — cold-start matters).
  local    clone + pip-audit/npm audit (forks without Dependabot, offline demos).
  auto     webhook, falling back to local when the Dependabot API says the
           feature is disabled on this repo (403/404).

Remediation:
  file_finding()      finding -> deduped issue, routed devin-fix / human-triage
  dispatch()          Devin session (playbook attached, ACU-capped, structured
                      output) — deferred to a persisted queue at max concurrency
  poll()              advances sessions, drains the queue, polls Devin Reviews
  handle_pr_event()   PR opened -> trigger Devin Review (second agent)
                      PR merged -> run state 'merged' (the metric that matters)
"""
import asyncio
import time

from . import alerts, github_client as gh, store
from .config import settings
from .devin_client import get_client
from .playbook import ensure_playbook

devin = get_client()

PROMPT_TEMPLATE = """Remediate the dependency vulnerability described in GitHub issue #{issue_number}
of {repo} (branch {branch}). Follow the attached playbook exactly.

Issue title: {title}

Issue body:
{body}
"""


# ---------- detection ----------

async def sync_findings():
    """Startup/periodic detection. Webhooks handle the live stream; this covers
    the backfill and the local-scanner fallback."""
    mode = settings.SCANNER_MODE
    await store.log_event("sync.start", mode=mode, repo=settings.TARGET_REPO)

    if mode in ("webhook", "auto") and not settings.SIMULATE and settings.GITHUB_TOKEN:
        alerts_json = await gh.list_dependabot_alerts()
        if alerts_json is not None:
            new = 0
            for a in alerts_json:
                if await file_finding(alerts.from_dependabot(a)):
                    new += 1
            await store.log_event("sync.dependabot", alerts=len(alerts_json), new=new)
            return
        await store.log_event("sync.dependabot_unavailable",
                              hint="enable Dependabot alerts on the fork, or SCANNER_MODE=local")
        if mode == "webhook":
            return

    # local fallback (also the path SIMULATE/DRY_RUN demos exercise)
    from .scanner import run_scan  # heavy import kept out of the hot path
    try:
        findings = await asyncio.to_thread(run_scan)
    except Exception as e:  # noqa: BLE001
        await store.log_event("sync.local_error", error=str(e)[:300])
        return
    new = 0
    for f in findings:
        if await file_finding(f):
            new += 1
    await store.log_event("sync.local", findings=len(findings), new=new)


async def file_finding(f: dict) -> bool:
    """Dedup, file the issue, route by triage policy. Returns True if new."""
    if await store.finding_exists(f["fingerprint"]):
        return False
    issue_number = None
    if settings.DRY_RUN:
        await store.log_event("finding.dry_run", package=f["package"], source=f.get("source"),
                              ecosystem=f["ecosystem"], auto_fixable=f["auto_fixable"])
    else:
        issue_number = await gh.find_issue_by_fingerprint(f["fingerprint"])
        if issue_number is None:
            label = settings.LABEL_TRIGGER if f["auto_fixable"] else settings.LABEL_TRIAGE
            title = f"[{f.get('source','deps')}][{f['ecosystem']}] {f['package']}: " \
                    f"{len(f['advisories'])} finding(s)"
            issue_number = await gh.create_issue(title, gh.issue_body_for(f), ["security", label])
            await store.log_event("issue.created", issue=issue_number, package=f["package"],
                                  routed_to="devin" if f["auto_fixable"] else "human")
            # labeling at creation does NOT fire the webhook 'labeled' action for
            # ourselves reliably across providers — dispatch directly when auto-fixable
            if f["auto_fixable"]:
                await store.save_finding(f, issue_number)
                await dispatch(issue_number)
                return True
    await store.save_finding(f, issue_number)
    return True


async def resolve_finding_by_fingerprint(fp: str, reason: str):
    """A Dependabot 'fixed'/'dismissed' event closes the loop on our side."""
    issue = await store.finding_issue(fp)
    if issue and not settings.DRY_RUN:
        await gh.comment(issue, f"✅ GitHub reports this alert is now **{reason}**. Closing.")
        await gh.close_issue(issue, "completed" if reason == "fixed" else "not_planned")
    await store.log_event("finding.resolved", fingerprint=fp, reason=reason, issue=issue)


# ---------- dispatch ----------

async def dispatch(issue_number: int):
    existing = await store.run_for_issue(issue_number)
    if existing and existing["state"] not in ("failed", "timeout"):
        await store.log_event("dispatch.skipped_duplicate", issue=issue_number)
        return
    if await store.active_count() >= settings.MAX_CONCURRENT_SESSIONS:
        await store.enqueue(issue_number)
        await store.log_event("dispatch.queued", issue=issue_number)
        return

    if settings.DRY_RUN:
        issue = {"title": f"issue {issue_number}", "body": ""}
    else:
        issue = await gh.get_issue(issue_number)
    prompt = PROMPT_TEMPLATE.format(
        repo=settings.TARGET_REPO, branch=settings.TARGET_BRANCH,
        issue_number=issue_number, title=issue["title"],
        body=(issue.get("body") or "")[:4000])

    playbook_id = await ensure_playbook()
    session = await devin.create_session(prompt, title=f"Sentinel: {issue['title'][:80]}",
                                         tags=["sentinel", "dependency-remediation"],
                                         playbook_id=playbook_id)
    await store.create_run(issue_number, None, session["session_id"], session["url"])
    await store.log_event("session.created", issue=issue_number,
                          session=session["session_id"], playbook=playbook_id or "none")
    if not settings.DRY_RUN:
        await gh.set_labels(issue_number, add=[settings.LABEL_IN_PROGRESS])
        await gh.comment(issue_number,
                         f"🤖 **Devin Sentinel** dispatched a session for this issue.\n\n"
                         f"Session: {session['url']}\nPlaybook: `{settings.PLAYBOOK_TITLE}`\n"
                         f"Guardrails: max {settings.MAX_ACU_PER_SESSION} ACUs, "
                         f"{settings.SESSION_TIMEOUT_MIN} min timeout.")


# ---------- lifecycle ----------

async def _finish(run: dict, state: str, note: str, labels_add: list[str],
                  labels_rm: list[str], **extra):
    await store.update_run(run["id"], state=state, **extra)
    await store.log_event(f"session.{state}", issue=run["issue_number"], session=run["session_id"])
    if not settings.DRY_RUN:
        await gh.set_labels(run["issue_number"], add=labels_add, remove=labels_rm)
        await gh.comment(run["issue_number"], note)


async def _poll_run(run: dict):
    try:
        s = await devin.get_session(run["session_id"])
    except Exception as e:  # noqa: BLE001
        await store.log_event("poll.error", session=run["session_id"], error=str(e)[:200])
        return

    acus = s.get("acus_consumed", 0)
    await store.update_run(run["id"], acus=acus, state="running")
    detail, status = s.get("status_detail"), s.get("status")
    prs = s.get("pull_requests") or []
    so = s.get("structured_output") or {}
    elapsed_min = (time.time() - run["created_at"]) / 60

    if prs and not run.get("pr_url"):
        pr_url = prs[0]["pr_url"]
        await store.update_run(run["id"], pr_url=pr_url, state="pr_open")
        await store.log_event("pr.opened", issue=run["issue_number"], pr=pr_url, acus=acus)
        if not settings.DRY_RUN:
            await gh.set_labels(run["issue_number"], add=[settings.LABEL_PR_OPEN])
            await gh.comment(run["issue_number"], f"🔀 Devin opened a PR: {pr_url}")
        run["pr_url"] = pr_url
        await request_review(run)

    if detail == "finished" or status == "exit":
        outcome = so.get("outcome", "fixed" if run.get("pr_url") else "partial")
        if outcome == "fixed":
            await _finish(run, "done",
                          f"✅ **Devin finished.** {so.get('summary', 'Session finished.')}\n\n"
                          f"*Tests:* {so.get('tests_run', 'n/a')}\n*ACUs:* {acus}",
                          [], [settings.LABEL_IN_PROGRESS],
                          structured_output=str(so), acus=acus)
        else:
            await _finish(run, "blocked",
                          f"🟠 **Devin stopped (outcome: {outcome}).** {so.get('summary', '')}\n\n"
                          f"Risk notes: {so.get('risk_notes', 'n/a')}",
                          [settings.LABEL_BLOCKED], [settings.LABEL_IN_PROGRESS],
                          structured_output=str(so), acus=acus)

    elif detail == "waiting_for_user":
        if not run["nudged"]:
            await devin.send_message(run["session_id"],
                                     "Automated reply from Sentinel: proceed with the most "
                                     "conservative option that satisfies the playbook. If "
                                     "genuinely blocked, finish with outcome=blocked and explain.")
            await store.update_run(run["id"], nudged=1)
            await store.log_event("session.nudged", session=run["session_id"])
        else:
            await _finish(run, "blocked",
                          f"🟠 Devin needs human input — continue in the session: {run['session_url']}",
                          [settings.LABEL_BLOCKED], [settings.LABEL_IN_PROGRESS], acus=acus)

    elif status == "error":
        await _finish(run, "failed", "🔴 Session errored: " + run["session_url"],
                      [settings.LABEL_FAILED], [settings.LABEL_IN_PROGRESS], acus=acus)

    elif elapsed_min > settings.SESSION_TIMEOUT_MIN:
        await _finish(run, "timeout",
                      f"🔴 Session exceeded the {settings.SESSION_TIMEOUT_MIN} min budget.",
                      [settings.LABEL_FAILED], [settings.LABEL_IN_PROGRESS], acus=acus)


# ---------- second agent: Devin Review ----------

async def request_review(run: dict):
    if not settings.ENABLE_DEVIN_REVIEW or not run.get("pr_url"):
        return
    if run.get("review_status"):
        return  # one review request per PR head; 'synchronize' re-triggers via webhook
    try:
        await devin.trigger_review(run["pr_url"])
        await store.update_run(run["id"], review_status="pending")
        await store.log_event("review.requested", pr=run["pr_url"])
    except Exception as e:  # noqa: BLE001
        await store.log_event("review.error", pr=run["pr_url"], error=str(e)[:200])


async def _poll_reviews():
    for run in await store.runs_awaiting_review():
        review = await devin.get_review(run["pr_url"])
        if not review:
            continue
        status = review.get("status")
        if status != run.get("review_status"):
            await store.update_run(run["id"], review_status=status)
            if status == "completed":
                await store.log_event("review.completed", pr=run["pr_url"])
                if not settings.DRY_RUN:
                    await gh.set_labels(run["issue_number"], add=[settings.LABEL_REVIEWED])
                    await gh.comment(run["issue_number"],
                                     f"🔍 **Devin Review completed** on {run['pr_url']} — "
                                     "see the review comments on the PR before merging.")
            elif status == "errored":
                await store.log_event("review.errored", pr=run["pr_url"])


async def handle_pr_event(action: str, pr: dict):
    pr_url = pr.get("html_url", "")
    run = await store.run_for_pr(pr_url)
    if not run:
        return
    if action in ("opened", "ready_for_review", "synchronize"):
        if action == "synchronize":
            await store.update_run(run["id"], review_status=None)
            run["review_status"] = None
        await request_review(run)
    elif action == "closed" and pr.get("merged"):
        await store.update_run(run["id"], state="merged")
        await store.log_event("pr.merged", pr=pr_url, issue=run["issue_number"])


# ---------- the loop ----------

async def poll():
    await asyncio.gather(*(_poll_run(r) for r in await store.active_runs()))
    await _poll_reviews()
    free = settings.MAX_CONCURRENT_SESSIONS - await store.active_count()
    if free > 0:
        for issue_number in await store.dequeue_batch(free):
            await dispatch(issue_number)
