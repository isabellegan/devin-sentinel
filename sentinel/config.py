"""Central configuration, loaded from environment variables."""
import os


def _bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes")


class Settings:
    # --- Devin API ---
    DEVIN_API_BASE = os.getenv("DEVIN_API_BASE", "https://api.devin.ai")
    DEVIN_API_KEY = os.getenv("DEVIN_API_KEY", "")          # service user key (cog_...)
    DEVIN_ORG_ID = os.getenv("DEVIN_ORG_ID", "")
    DEVIN_PLAYBOOK_ID = os.getenv("DEVIN_PLAYBOOK_ID", "")  # optional override; auto-created if empty
    PLAYBOOK_TITLE = os.getenv("PLAYBOOK_TITLE", "Superset Dependency Remediation")
    ENABLE_DEVIN_REVIEW = _bool("ENABLE_DEVIN_REVIEW", "true")
    # Self-healing review loop: when the review agent (or a human) requests changes,
    # feed the feedback back into the original session for automatic rework. Cap the
    # number of autonomous rounds before escalating to a human.
    ENABLE_SELF_HEAL = _bool("ENABLE_SELF_HEAL", "true")
    MAX_REVIEW_REVISIONS = int(os.getenv("MAX_REVIEW_REVISIONS", "2"))

    # --- GitHub ---
    GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")            # PAT with repo + security_events on the fork
    TARGET_REPO = os.getenv("TARGET_REPO", "")              # e.g. "yourname/superset"
    TARGET_BRANCH = os.getenv("TARGET_BRANCH", "master")
    WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")        # GitHub webhook HMAC secret

    # --- Detection mode ---
    # webhook  = Dependabot/code-scanning webhooks + REST backfill (zero-maintenance default)
    # local    = clone + pip-audit/npm audit (works on forks without Dependabot, and offline demos)
    # auto     = webhook, falling back to local if the Dependabot API is unavailable on the repo
    SCANNER_MODE = os.getenv("SCANNER_MODE", "auto")
    AUTOFIX_CODE_SCANNING = _bool("AUTOFIX_CODE_SCANNING", "false")  # code fixes default to human triage

    # --- Labels (routing contract) ---
    LABEL_TRIGGER = os.getenv("LABEL_TRIGGER", "devin-fix")
    LABEL_TRIAGE = os.getenv("LABEL_TRIAGE", "needs-human-triage")
    LABEL_IN_PROGRESS = "devin-in-progress"
    LABEL_PR_OPEN = "devin-pr-open"
    LABEL_REVIEWED = "devin-reviewed"
    LABEL_BLOCKED = "devin-blocked"
    LABEL_FAILED = "devin-failed"

    # --- Guardrails ---
    MAX_CONCURRENT_SESSIONS = int(os.getenv("MAX_CONCURRENT_SESSIONS", "3"))
    MAX_ACU_PER_SESSION = int(os.getenv("MAX_ACU_PER_SESSION", "10"))
    SESSION_TIMEOUT_MIN = int(os.getenv("SESSION_TIMEOUT_MIN", "90"))

    # --- Loops ---
    SYNC_INTERVAL_MIN = int(os.getenv("SYNC_INTERVAL_MIN", os.getenv("SCAN_INTERVAL_MIN", "1440")))
    POLL_INTERVAL_SEC = int(os.getenv("POLL_INTERVAL_SEC", "60"))
    SYNC_ON_STARTUP = _bool("SYNC_ON_STARTUP", os.getenv("SCAN_ON_STARTUP", "true"))

    # --- Modes ---
    SIMULATE = _bool("SIMULATE")        # fake Devin API (no key needed)
    DRY_RUN = _bool("DRY_RUN")          # detect + log, but never write to GitHub

    DB_PATH = os.getenv("DB_PATH", "/data/sentinel.db")
    WORKDIR = os.getenv("WORKDIR", "/tmp/sentinel-work")


settings = Settings()
