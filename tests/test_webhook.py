"""Webhook security + idempotency + lifecycle, against the real ASGI app."""
import hashlib
import hmac
import json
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
