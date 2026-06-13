"""Async Devin v3 API client (+ drop-in simulator for keyless demos).

  POST /v3/organizations/{org}/sessions               create remediation session
  GET  /v3/organizations/{org}/sessions/{id}          poll lifecycle
  POST /v3/organizations/{org}/sessions/{id}/messages nudge / self-heal feedback
  POST /v3/organizations/{org}/pr-reviews             trigger Devin Review (2nd agent)
  GET  /v3/organizations/{org}/pr-reviews?pr_url=     poll review status + verdict

The review verdict (approve / request_changes) closes the actor-critic loop: when
the critic requests changes, its comments are POSTed back to the original session's
/messages endpoint and the run reverts to 'revising' — no human in the middle.

Sessions carry a structured_output_schema so Devin reports a machine-readable
outcome — metrics come from the API contract, not log scraping.
"""
import os
import random
import time
import uuid

from . import http
from .config import settings

STRUCTURED_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "outcome": {"type": "string", "enum": ["fixed", "partial", "blocked", "not_applicable"]},
        "pr_url": {"type": "string"},
        "summary": {"type": "string"},
        "tests_run": {"type": "string"},
        "risk_notes": {"type": "string"},
    },
    "required": ["outcome", "summary"],
}


class DevinClient:
    def _url(self, path: str) -> str:
        return f"{settings.DEVIN_API_BASE}/v3/organizations/{settings.DEVIN_ORG_ID}{path}"

    def _headers(self):
        return {"Authorization": f"Bearer {settings.DEVIN_API_KEY}"}

    async def create_session(self, prompt: str, title: str, tags: list[str],
                             playbook_id: str | None = None) -> dict:
        payload = {
            "prompt": prompt,
            "title": title,
            "tags": tags,
            "repos": [f"github.com/{settings.TARGET_REPO}"],
            "max_acu_limit": settings.MAX_ACU_PER_SESSION,
            "structured_output_schema": STRUCTURED_OUTPUT_SCHEMA,
        }
        if playbook_id:
            payload["playbook_id"] = playbook_id
        r = await http.request("POST", self._url("/sessions"),
                               headers=self._headers(), json=payload)
        return r.json()

    async def get_session(self, session_id: str) -> dict:
        r = await http.request("GET", self._url(f"/sessions/{session_id}"),
                               headers=self._headers())
        return r.json()

    async def send_message(self, session_id: str, message: str):
        await http.request("POST", self._url(f"/sessions/{session_id}/messages"),
                           headers=self._headers(), json={"message": message},
                           raise_for_status=False)

    async def trigger_review(self, pr_url: str) -> dict:
        r = await http.request("POST", self._url("/pr-reviews"),
                               headers=self._headers(), json={"pr_url": pr_url})
        return r.json()

    async def get_review(self, pr_url: str) -> dict | None:
        r = await http.request("GET", self._url("/pr-reviews"), headers=self._headers(),
                               params={"pr_url": pr_url}, raise_for_status=False)
        return r.json() if r.status_code == 200 else None


class SimulatedDevinClient:
    """State machine mimicking session + review lifecycles for demos/tests."""

    def __init__(self):
        self._sessions: dict[str, dict] = {}
        self._reviews: dict[str, dict] = {}

    async def create_session(self, prompt: str, title: str, tags: list[str],
                             playbook_id: str | None = None) -> dict:
        sid = f"devin-sim-{uuid.uuid4().hex[:8]}"
        self._sessions[sid] = {"created": time.time(), "polls": 0,
                               "fail": random.random() < float(os.getenv("SIM_FAIL_RATE", "0.15")),
                               "title": title}
        return {"session_id": sid, "url": f"https://app.devin.ai/sessions/{sid}",
                "status": "new", "tags": tags, "pull_requests": [], "acus_consumed": 0}

    async def get_session(self, session_id: str) -> dict:
        s = self._sessions[session_id]
        s["polls"] += 1
        base = {"session_id": session_id, "url": f"https://app.devin.ai/sessions/{session_id}",
                "tags": [], "acus_consumed": round(min(s["polls"] * 0.7, 6.5), 2)}
        if s["polls"] < 2:
            return {**base, "status": "running", "status_detail": "working", "pull_requests": []}
        if s["fail"]:
            return {**base, "status": "running", "status_detail": "waiting_for_user",
                    "pull_requests": []}
        pr = s.setdefault("pr", f"https://github.com/{settings.TARGET_REPO}/pull/{random.randint(100, 999)}")
        return {**base, "status": "running", "status_detail": "finished",
                "pull_requests": [{"pr_url": pr, "pr_state": "open"}],
                "structured_output": {"outcome": "fixed", "pr_url": pr,
                                      "summary": f"Simulated fix for: {s['title']}",
                                      "tests_run": "targeted suite (simulated)"}}

    async def send_message(self, session_id: str, message: str):
        # any inbound message (nudge or self-heal feedback) un-sticks the session
        self._sessions[session_id]["fail"] = False

    async def trigger_review(self, pr_url: str) -> dict:
        rev = self._reviews.setdefault(pr_url, {"round": 0, "polls": 0})
        rev["round"] += 1
        rev["polls"] = 0
        return {"status": "pending", "pr_number": 0, "repo_path": settings.TARGET_REPO,
                "commit_sha": "sim", "created_at": "now"}

    async def get_review(self, pr_url: str) -> dict | None:
        rev = self._reviews.get(pr_url)
        if rev is None:
            return None
        rev["polls"] += 1
        if rev["polls"] < 3:
            status = ["pending", "running"][rev["polls"] - 1]
            return {"status": status, "pr_number": 0, "repo_path": settings.TARGET_REPO}
        # SIM_REVIEW_CHANGES controls the critic: '0' always approves; '1' requests changes
        # on the first round then approves the rework (demos the self-heal happy path);
        # 'always' never approves (demos bounded escalation to a human).
        mode = os.getenv("SIM_REVIEW_CHANGES", "0").lower()
        wants_changes = mode == "always" or (mode in ("1", "true", "yes") and rev["round"] == 1)
        if wants_changes:
            return {"status": "completed", "verdict": "request_changes",
                    "pr_number": 0, "repo_path": settings.TARGET_REPO,
                    "summary": "Lockfile was hand-edited instead of regenerated.",
                    "comments": [{"path": "requirements/base.txt",
                                  "body": "Regenerate the compiled requirements with "
                                          "`uv pip compile` rather than editing pins by hand."}]}
        return {"status": "completed", "verdict": "approve",
                "pr_number": 0, "repo_path": settings.TARGET_REPO,
                "summary": "Minimal, correct version bump; lockfile regenerated. LGTM."}


def get_client():
    return SimulatedDevinClient() if settings.SIMULATE else DevinClient()
