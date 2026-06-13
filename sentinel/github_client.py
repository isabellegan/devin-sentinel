"""Async GitHub REST client: issues, labels, comments, Dependabot alert backfill."""
from . import http
from .config import settings

API = "https://api.github.com"
FP_MARKER = "<!-- sentinel-fingerprint:{fp} -->"


def _headers():
    return {"Authorization": f"Bearer {settings.GITHUB_TOKEN}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def _repo_url(path: str) -> str:
    return f"{API}/repos/{settings.TARGET_REPO}{path}"


async def ensure_labels():
    wanted = {
        settings.LABEL_TRIGGER: ("0E8A16", "Sentinel: dispatch to Devin"),
        settings.LABEL_TRIAGE: ("FBCA04", "Sentinel: human decision needed"),
        settings.LABEL_IN_PROGRESS: ("1D76DB", "Devin session running"),
        settings.LABEL_PR_OPEN: ("5319E7", "Devin opened a PR"),
        settings.LABEL_REVIEWED: ("0E8A16", "Devin Review completed"),
        settings.LABEL_BLOCKED: ("D93F0B", "Devin needs human input"),
        settings.LABEL_FAILED: ("B60205", "Session failed/timed out"),
        "security": ("B60205", "Security finding"),
    }
    for name, (color, desc) in wanted.items():
        await http.request("POST", _repo_url("/labels"), headers=_headers(),
                           json={"name": name, "color": color, "description": desc},
                           raise_for_status=False, retries=0)


async def list_dependabot_alerts() -> list[dict] | None:
    """Backfill source. Returns None when Dependabot isn't enabled on the repo
    (403/404) — the signal SCANNER_MODE=auto uses to fall back to local scanning."""
    alerts, page = [], 1
    while True:
        r = await http.request("GET", _repo_url("/dependabot/alerts"),
                               headers=_headers(), raise_for_status=False,
                               params={"state": "open", "per_page": 100, "page": page})
        if r.status_code in (403, 404):
            return None
        r.raise_for_status()
        batch = r.json()
        alerts.extend(batch)
        if len(batch) < 100:
            return alerts
        page += 1


def issue_body_for(finding: dict) -> str:
    advisories = "\n".join(f"- `{a}`" for a in finding["advisories"])
    desc = "\n".join(f"> {d}" for d in finding.get("descriptions", []) if d)
    fix = finding.get("fix_version") or "_no fixed release published yet_"
    return f"""{FP_MARKER.format(fp=finding["fingerprint"])}
## Vulnerable dependency: `{finding["package"]}` ({finding["ecosystem"]})

| | |
|---|---|
| Source | {finding.get("source", "local scan")} |
| Installed / affected | `{finding["installed"]}` |
| Fix | `{fix}` |
| Severity | {finding["severity"]} |
| Manifest | `{finding["manifest"]}` |

### Advisories
{advisories}

{desc}

### Acceptance criteria
- [ ] Dependency upgraded in `{finding["manifest"]}` following this repo's pinning conventions
- [ ] Lockfile/compiled requirements regenerated with the repo's own tooling
- [ ] Relevant test suite passes; no unrelated changes
- [ ] PR references this issue (`Fixes #<this>`)

_Filed automatically by Devin Sentinel._
"""


async def find_issue_by_fingerprint(fp: str) -> int | None:
    q = f'repo:{settings.TARGET_REPO} in:body "sentinel-fingerprint:{fp}"'
    r = await http.request("GET", f"{API}/search/issues", headers=_headers(),
                           params={"q": q}, raise_for_status=False)
    items = r.json().get("items", []) if r.status_code == 200 else []
    return items[0]["number"] if items else None


async def create_issue(title: str, body: str, labels: list[str]) -> int:
    r = await http.request("POST", _repo_url("/issues"), headers=_headers(),
                           json={"title": title, "body": body, "labels": labels})
    return r.json()["number"]


async def comment(issue_number: int, body: str):
    await http.request("POST", _repo_url(f"/issues/{issue_number}/comments"),
                       headers=_headers(), json={"body": body}, raise_for_status=False)


async def set_labels(issue_number: int, add: list[str] | None = None,
                     remove: list[str] | None = None):
    for label in add or []:
        await http.request("POST", _repo_url(f"/issues/{issue_number}/labels"),
                           headers=_headers(), json={"labels": [label]}, raise_for_status=False)
    for label in remove or []:
        await http.request("DELETE", _repo_url(f"/issues/{issue_number}/labels/{label}"),
                           headers=_headers(), raise_for_status=False, retries=0)


async def close_issue(issue_number: int, reason: str = "completed"):
    await http.request("PATCH", _repo_url(f"/issues/{issue_number}"),
                       headers=_headers(), json={"state": "closed", "state_reason": reason},
                       raise_for_status=False)


async def get_issue(issue_number: int) -> dict:
    r = await http.request("GET", _repo_url(f"/issues/{issue_number}"), headers=_headers())
    return r.json()
