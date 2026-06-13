"""Scanner — the event source.

Shallow-clones the target repo, runs pip-audit against requirements/base.txt and
npm audit against each JS package lockfile, normalizes everything into Finding
dicts, and classifies each as auto-fixable or needs-human-triage.

Triage policy (deliberately conservative):
  auto-fixable  = a fix version exists AND the bump is patch/minor.
  human triage  = no fix released, or the fix is a major version bump
                  (e.g. Flask 2.3.3 -> 3.1.x in Superset would ripple through
                  flask-appbuilder — a human should own that call).
"""
import hashlib
import json
import subprocess
import shutil
import os

from .config import settings

PY_REQ_FILES = ["requirements/base.txt"]
JS_PACKAGES = ["superset-frontend", "superset-websocket", "superset-embedded-sdk"]


def _sh(cmd: list[str], cwd: str | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def _fingerprint(ecosystem: str, package: str, advisories: list[str]) -> str:
    raw = f"{ecosystem}:{package}:{','.join(sorted(advisories))}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _major(v: str | None) -> int | None:
    try:
        return int(str(v).lstrip("v").split(".")[0])
    except (ValueError, AttributeError, IndexError):
        return None


def clone_target(workdir: str) -> str:
    repo_dir = os.path.join(workdir, "target")
    if os.path.exists(repo_dir):
        shutil.rmtree(repo_dir)
    os.makedirs(workdir, exist_ok=True)
    url = f"https://github.com/{settings.TARGET_REPO}.git"
    r = _sh(["git", "clone", "--depth", "1", "--branch", settings.TARGET_BRANCH, url, repo_dir])
    if r.returncode != 0:
        raise RuntimeError(f"clone failed: {r.stderr[-500:]}")
    return repo_dir


def scan_python(repo_dir: str) -> list[dict]:
    findings = []
    for req in PY_REQ_FILES:
        path = os.path.join(repo_dir, req)
        if not os.path.exists(path):
            continue
        r = _sh(["pip-audit", "-r", path, "--no-deps", "--disable-pip", "-f", "json"])
        if not r.stdout.strip():
            continue
        try:
            data = json.loads(r.stdout)
        except json.JSONDecodeError:
            continue
        for dep in data.get("dependencies", []):
            vulns = dep.get("vulns") or []
            if not vulns:
                continue
            advisories = [v["id"] for v in vulns]
            fixes = sorted({fv for v in vulns for fv in (v.get("fix_versions") or [])})
            fix = fixes[-1] if fixes else None
            installed = dep.get("version")
            auto = bool(fix) and _major(fix) == _major(installed)
            findings.append({
                "source": "local-scan",
                "ecosystem": "python",
                "package": dep["name"],
                "installed": installed,
                "fix_version": fix,
                "advisories": advisories,
                "severity": "unknown",  # PYSEC feed doesn't always carry severity
                "auto_fixable": auto,
                "manifest": req,
                "descriptions": [v.get("description", "")[:300] for v in vulns],
                "fingerprint": _fingerprint("python", dep["name"], advisories),
            })
    return findings


def scan_js(repo_dir: str) -> list[dict]:
    findings = []
    for pkg in JS_PACKAGES:
        pkg_dir = os.path.join(repo_dir, pkg)
        if not os.path.exists(os.path.join(pkg_dir, "package-lock.json")):
            continue
        r = _sh(["npm", "audit", "--package-lock-only", "--json"], cwd=pkg_dir)
        try:
            data = json.loads(r.stdout)
        except json.JSONDecodeError:
            continue
        for name, v in (data.get("vulnerabilities") or {}).items():
            sev = v.get("severity", "unknown")
            if sev in ("info", "low"):
                continue  # don't burn ACUs on noise
            advisories = [str(x.get("url", x)) if isinstance(x, dict) else str(x)
                          for x in v.get("via", []) if not isinstance(x, str)]
            if not advisories:
                continue  # purely transitive echo of another entry
            # file: deps (local packages) trip npm advisory name-collisions — flag for humans
            local = bool(v.get("isDirect")) and not v.get("fixAvailable")
            findings.append({
                "source": "local-scan",
                "ecosystem": "npm",
                "package": name,
                "installed": str(v.get("range", "?")),
                "fix_version": "via npm audit fix / overrides" if v.get("fixAvailable") else None,
                "advisories": advisories[:5],
                "severity": sev,
                "auto_fixable": bool(v.get("fixAvailable")) and not local,
                "manifest": f"{pkg}/package-lock.json",
                "descriptions": [],
                "fingerprint": _fingerprint("npm", f"{pkg}:{name}", advisories[:5]),
            })
    return findings


def run_scan() -> list[dict]:
    repo_dir = clone_target(settings.WORKDIR)
    return scan_python(repo_dir) + scan_js(repo_dir)
