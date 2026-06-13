"""The triage policy is the system's trust boundary — prove it."""
from sentinel.alerts import _same_major, from_dependabot, from_code_scanning


def test_same_major_clean_patch():
    assert _same_major("2.13.0", ">= 2.0.0, < 2.13.0") is True


def test_open_ended_range_is_hidden_major_bump():
    # '< 3.1.3' includes 2.x installs; patching to 3.1.3 may be a major bump
    assert _same_major("3.1.3", "< 3.1.3") is False


def test_cross_major_range_goes_to_human():
    assert _same_major("3.1.3", ">= 2.0.0, < 3.1.3") is False


def test_no_patch_goes_to_human():
    assert _same_major(None, ">= 3.0, < 4.0") is False


def test_dependabot_pyjwt_shape_routes_to_devin():
    alert = {
        "number": 1,
        "dependency": {"package": {"ecosystem": "pip", "name": "pyjwt"},
                       "manifest_path": "requirements/base.txt"},
        "security_advisory": {"ghsa_id": "GHSA-x", "cve_id": "CVE-1", "severity": "high",
                              "summary": "sig bypass"},
        "security_vulnerability": {"severity": "high",
                                   "vulnerable_version_range": ">= 2.0.0, < 2.13.0",
                                   "first_patched_version": {"identifier": "2.13.0"}},
    }
    f = from_dependabot(alert)
    assert f["auto_fixable"] is True
    assert f["fingerprint"] == from_dependabot(alert)["fingerprint"]  # stable dedupe key


def test_code_scanning_defaults_to_human_triage():
    f = from_code_scanning({"rule": {"id": "py/sql-injection", "severity": "error"},
                            "most_recent_instance": {"location": {"path": "a.py", "start_line": 3},
                                                     "message": {"text": "tainted"}}})
    assert f["auto_fixable"] is False
