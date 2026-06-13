import os

# config reads env at import time — set demo-safe values before any sentinel import
os.environ.update({
    "SIMULATE": "true", "DRY_RUN": "true", "SCANNER_MODE": "local",
    "SYNC_ON_STARTUP": "false", "POLL_INTERVAL_SEC": "3600",
    "WEBHOOK_SECRET": "test-secret", "TARGET_REPO": "demo/superset",
    "DB_PATH": "/tmp/sentinel-test/sentinel.db",
    "SIM_FAIL_RATE": "0",  # deterministic simulator in tests
})

import pathlib  # noqa: E402
import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def clean_db():
    p = pathlib.Path("/tmp/sentinel-test/sentinel.db")
    p.parent.mkdir(exist_ok=True)
    if p.exists():
        p.unlink()
    yield
