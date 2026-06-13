"""Webhook security + idempotency + lifecycle, against the real ASGI app."""
import asyncio
import hashlib
import hmac
import json
import os
import time

from fastapi.testclient import TestClient

from sentinel.main import app

SECRET = b"test-secret"


def _sig(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET, body, hashlib.sha256).hexdigest()


def _post(client, event, payload, delivery, sign=True):
    body = json.dumps(payload).encode()
    headers = {"X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
               "Content-Type": "application/json"}
    if sign:
        headers["X-Hub-Signature-256"] = _sig(body)
    return client.post("/webhook/github", content=body, headers=headers)


def test_unsigned_request_rejected():
    with TestClient(app) as c:
        r = _post(c, "issues", {"action": "opened"}, "d1", sign=False)
        assert r.status_code == 401


def test_duplicate_delivery_ignored():
    payload = {"action": "labeled", "label": {"name": "devin-fix"},
               "issue": {"number": 5, "title": "t", "labels": []}}
    with TestClient(app) as c:
        assert _post(c, "issues", payload, "same-id").json().get("dispatched") == 5
        assert "duplicate_delivery" in _post(c, "issues", payload, "same-id").json()


def test_dependabot_alert_to_session_to_merge():
    alert = {"action": "created", "alert": {
        "number": 9,
        "dependency": {"package": {"ecosystem": "pip", "name": "pyjwt"},
                       "manifest_path": "requirements/base.txt"},
        "security_advisory": {"ghsa_id": "GHSA-y", "severity": "high", "summary": "s"},
        "security_vulnerability": {"severity": "high",
                                   "vulnerable_version_range": ">= 2.0, < 2.13.0",
                                   "first_patched_version": {"identifier": "2.13.0"}}}}
    with TestClient(app) as c:
        assert _post(c, "dependabot_alert", alert, "a1").json()["ok"]
        # label-driven dispatch (the human-override path) creates a run
        _post(c, "issues", {"action": "labeled", "label": {"name": "devin-fix"},
                            "issue": {"number": 7, "title": "t", "labels": []}}, "a2")
        # drive the simulated session to completion via the poll loop
        import asyncio
        from sentinel import orchestrator
        deadline = time.time() + 10
        pr_url = None
        while time.time() < deadline and not pr_url:
            asyncio.run(orchestrator.poll())
            runs = c.get("/api/runs").json()
            pr_url = next((r["pr_url"] for r in runs if r["pr_url"]), None)
        assert pr_url, "simulated session never opened a PR"
        # merge webhook closes the loop
        _post(c, "pull_request", {"action": "closed",
                                  "pull_request": {"html_url": pr_url, "merged": True}}, "a3")
        m = c.get("/api/metrics").json()
        assert m["prs_merged"] >= 1


def _run_for(client, issue_number):
    return next((r for r in client.get("/api/runs").json()
                 if r["issue_number"] == issue_number), None)


def test_self_healing_review_loop():
    """Critic requests changes -> feedback fed back to the original session -> rework ->
    re-review approves. The actor-critic loop closes without a human."""
    from sentinel import orchestrator

    os.environ["SIM_REVIEW_CHANGES"] = "1"  # first review round requests changes
    try:
        with TestClient(app) as c:
            _post(c, "issues", {"action": "labeled", "label": {"name": "devin-fix"},
                                "issue": {"number": 42, "title": "bump pyjwt", "labels": []}}, "h1")

            # 1) drive the session to a PR and the first review to 'changes_requested',
            #    which must flip the run into the 'revising' state with one rework round
            deadline, run = time.time() + 15, None
            while time.time() < deadline:
                asyncio.run(orchestrator.poll())
                run = _run_for(c, 42)
                if run and run["state"] == "revising":
                    break
            assert run and run["state"] == "revising", "self-heal never reverted to revising"
            assert run["revisions"] == 1
            pr_url = run["pr_url"]
            assert pr_url

            # 2) the reworked push (PR synchronize) re-triggers review -> approval
            _post(c, "pull_request",
                  {"action": "synchronize", "pull_request": {"html_url": pr_url}}, "h2")
            deadline, approved = time.time() + 15, False
            while time.time() < deadline:
                asyncio.run(orchestrator.poll())
                run = _run_for(c, 42)
                if run["review_status"] == "approved":
                    approved = True
                    break
            assert approved, "re-review never approved after rework"

            m = c.get("/api/metrics").json()
            assert m["self_heal_rounds"] >= 1
            assert m["runs_revised"] >= 1
    finally:
        os.environ["SIM_REVIEW_CHANGES"] = "0"


def test_native_pr_review_requests_changes_triggers_self_heal():
    """A GitHub pull_request_review with state=changes_requested also drives the loop."""
    from sentinel import orchestrator

    with TestClient(app) as c:
        _post(c, "issues", {"action": "labeled", "label": {"name": "devin-fix"},
                            "issue": {"number": 77, "title": "bump flask-cors", "labels": []}}, "n1")
        deadline, pr_url = time.time() + 15, None
        while time.time() < deadline and not pr_url:
            asyncio.run(orchestrator.poll())
            run = _run_for(c, 77)
            pr_url = run["pr_url"] if run else None
        assert pr_url

        r = _post(c, "pull_request_review",
                  {"action": "submitted",
                   "review": {"state": "changes_requested", "body": "Pin is too loose.",
                              "user": {"login": "senior-ic"}},
                   "pull_request": {"html_url": pr_url}}, "n2")
        assert r.json().get("self_heal") == "triggered"
        # the handler runs as a background task; pump the loop until it applies
        deadline = time.time() + 10
        while time.time() < deadline:
            run = _run_for(c, 77)
            if run and run["state"] == "revising":
                break
        assert run and run["state"] == "revising"
        assert run["revisions"] == 1
