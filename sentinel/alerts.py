"""Normalize GitHub-native security events into Sentinel findings.

Sources:
  dependabot_alert webhook / REST backfill   (current event)
  repository_vulnerability_alert webhook     (legacy event, best-effort)
  code_scanning_alert webhook                (GHAS / CodeQL)

Triage policy (same contract as the local scanner):
  auto-fixable  = a first_patched_version exists AND it stays within the major
                  version already in use (inferred from the vulnerable range).
  human triage  = no patch, a major bump, or — by default — any code-scanning
                  alert (code changes are riskier than dependency bumps;
                  flip AUTOFIX_CODE_SCANNING=true to route those to Devin too).
"""
import hashlib
import re

from .config import settings

_VER = re.compile(r"\d+(?:\.\d+)*")


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()[:16]


def _major(v: str | None) -> int | None:
    m = _VER.search(str(v or ""))
    return int(m.group().split(".")[0]) if m else None


def _same_major(patched: str | None, vulnerable_range: str | None) -> bool:
    """Conservative: auto-fix only when the vulnerable range provably stays
    inside the patched version's major. Requires (a) an explicit lower bound —
    an open range like '< 3.1.3' silently spans majors (a 2.x install patching
    to 3.1.3 is a major bump) — and (b) every version mentioned in the range
    sharing the patched major. Anything ambiguous goes to a human."""
    pm = _major(patched)
    vrange = (vulnerable_range or "").strip()
    if pm is None or not vrange.startswith((">", ">=")):
        return False
    range_majors = {int(m.split(".")[0]) for m in _VER.findall(vrange)}
    return range_majors == {pm}


def from_dependabot(alert: dict) -> dict:
    dep = alert.get("dependency", {})
    pkg = dep.get("package", {})
    adv = alert.get("security_advisory", {})
    vuln = alert.get("security_vulnerability", {})
    patched = (vuln.get("first_patched_version") or {}).get("identifier")
    vrange = vuln.get("vulnerable_version_range", "")
    ecosystem = pkg.get("ecosystem", "?")
    name = pkg.get("name", "?")
    advisories = [x for x in (adv.get("ghsa_id"), adv.get("cve_id")) if x]
    return {
        "source": "dependabot",
        "ecosystem": ecosystem,
        "package": name,
        "installed": vrange or "?",
        "fix_version": patched,
        "advisories": advisories or [f"dependabot-alert-{alert.get('number')}"],
        "severity": vuln.get("severity", adv.get("severity", "unknown")),
        "auto_fixable": bool(patched) and _same_major(patched, vrange),
        "manifest": dep.get("manifest_path", "?"),
        "descriptions": [str(adv.get("summary", ""))[:300]],
        "fingerprint": _fingerprint("gh", ecosystem, name, *advisories),
        "alert_url": alert.get("html_url"),
    }


def from_legacy_vulnerability(alert: dict) -> dict:
    """repository_vulnerability_alert payload (older orgs still emit this)."""
    name = alert.get("affected_package_name", "?")
    ghsa = alert.get("ghsa_id") or alert.get("external_identifier") or "unknown"
    patched = alert.get("fixed_in")
    vrange = alert.get("affected_range", "")
    return {
        "source": "dependabot-legacy",
        "ecosystem": "?",
        "package": name,
        "installed": vrange or "?",
        "fix_version": patched,
        "advisories": [ghsa],
        "severity": alert.get("severity", "unknown"),
        "auto_fixable": bool(patched) and _same_major(patched, vrange),
        "manifest": "?",
        "descriptions": [],
        "fingerprint": _fingerprint("gh", "?", name, str(ghsa)),
        "alert_url": alert.get("external_reference"),
    }


def from_code_scanning(alert: dict) -> dict:
    rule = alert.get("rule", {})
    inst = alert.get("most_recent_instance", {})
    loc = inst.get("location", {})
    rule_id = rule.get("id", "unknown-rule")
    path = loc.get("path", "?")
    return {
        "source": "code-scanning",
        "ecosystem": "code",
        "package": rule_id,
        "installed": f"{path}:{loc.get('start_line', '?')}",
        "fix_version": None,
        "advisories": [rule_id],
        "severity": rule.get("security_severity_level") or rule.get("severity", "unknown"),
        "auto_fixable": settings.AUTOFIX_CODE_SCANNING,
        "manifest": path,
        "descriptions": [str(rule.get("description", ""))[:300],
                         str(inst.get("message", {}).get("text", ""))[:300]],
        "fingerprint": _fingerprint("ghas", rule_id, path, str(loc.get("start_line"))),
        "alert_url": alert.get("html_url"),
    }
