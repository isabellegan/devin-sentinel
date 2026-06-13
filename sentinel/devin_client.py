"""Async Devin v3 API client (+ drop-in simulator for keyless demos).

  POST /v3/organizations/{org}/sessions               create remediation session
  GET  /v3/organizations/{org}/sessions/{id}          poll lifecycle
  POST /v3/organizations/{org}/sessions/{id}/messages nudge
  POST /v3/organizations/{org}/pr-reviews             trigger Devin Review (2nd agent)
  GET  /v3/organizations/{org}/pr-reviews?pr_url=     poll review status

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
        self._reviews: dict[str, int] = {}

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
        if random.random() < 0.5:
            self._sessions[session_id]["fail"] = False

    async def trigger_review(self, pr_url: str) -> dict:
        self._reviews[pr_url] = 0
        return {"status": "pending", "pr_number": 0, "repo_path": settings.TARGET_REPO,
                "commit_sha": "sim", "created_at": "now"}

    async def get_review(self, pr_url: str) -> dict | None:
        if pr_url not in self._reviews:
            return None
        self._reviews[pr_url] += 1
        status = ["pending", "running", "completed"][min(self._reviews[pr_url] - 1, 2)]
        return {"status": status, "pr_number": 0, "repo_path": settings.TARGET_REPO,
                "commit_sha": "sim", "created_at": "now"}


def get_client():
    return SimulatedDevinClient() if settings.SIMULATE else DevinClient()
