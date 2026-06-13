"""Async SQLite store (aiosqlite). The observability spine.

Tables
  findings    — one row per unique vulnerability/finding fingerprint
  runs        — one row per Devin session dispatched for an issue
  queue       — dispatches deferred by the concurrency guardrail (persisted)
  deliveries  — GitHub webhook delivery IDs (idempotency for redeliveries)
  kv          — small state (auto-created playbook id, detection mode resolved)
  events      — append-only audit log driving the dashboard timeline
"""
import json
import os
import time

import aiosqlite

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  fingerprint TEXT PRIMARY KEY,
  source TEXT, ecosystem TEXT, package TEXT, installed TEXT, fix_version TEXT,
  advisories TEXT, severity TEXT, auto_fixable INTEGER,
  issue_number INTEGER, created_at REAL
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  issue_number INTEGER, fingerprint TEXT,
  session_id TEXT, session_url TEXT,
  state TEXT,                 -- dispatched|running|pr_open|revising|done|merged|blocked|failed|timeout
  pr_url TEXT, acus REAL DEFAULT 0,
  review_status TEXT,         -- requested|pending|running|approved|changes_requested|errored
  structured_output TEXT,
  created_at REAL, updated_at REAL, finished_at REAL, merged_at REAL,
  nudged INTEGER DEFAULT 0,
  revisions INTEGER DEFAULT 0 -- self-healing rework rounds driven by review feedback
);
CREATE TABLE IF NOT EXISTS queue (
  issue_number INTEGER PRIMARY KEY, enqueued_at REAL
);
CREATE TABLE IF NOT EXISTS deliveries (
  delivery_id TEXT PRIMARY KEY, ts REAL
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, detail TEXT
);
"""

TERMINAL = ("done", "merged", "blocked", "failed", "timeout")
ACTIVE_SQL = "state NOT IN ('done','merged','blocked','failed','timeout')"

_db: aiosqlite.Connection | None = None


async def db() -> aiosqlite.Connection:
    global _db
    if _db is None:
        os.makedirs(os.path.dirname(settings.DB_PATH), exist_ok=True)
        _db = await aiosqlite.connect(settings.DB_PATH)
        _db.row_factory = aiosqlite.Row
        await _db.executescript(SCHEMA)
        # lightweight migrations for DBs created before a column existed
        for col, ddl in (("revisions", "ALTER TABLE runs ADD COLUMN revisions INTEGER DEFAULT 0"),):
            try:
                await _db.execute(ddl)
            except aiosqlite.OperationalError:
                pass  # column already present
        await _db.commit()
    return _db


async def close():
    global _db
    if _db is not None:
        await _db.close()
        _db = None


async def log_event(kind: str, **detail):
    c = await db()
    await c.execute("INSERT INTO events (ts, kind, detail) VALUES (?,?,?)",
                    (time.time(), kind, json.dumps(detail)))
    await c.commit()
    print(f"[event] {kind} {json.dumps(detail)}", flush=True)


# ---- kv ----

async def kv_get(k: str) -> str | None:
    c = await db()
    row = await (await c.execute("SELECT v FROM kv WHERE k=?", (k,))).fetchone()
    return row["v"] if row else None


async def kv_set(k: str, v: str):
    c = await db()
    await c.execute("INSERT INTO kv (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    await c.commit()


# ---- webhook idempotency ----

async def seen_delivery(delivery_id: str) -> bool:
    if not delivery_id:
        return False
    c = await db()
    cur = await c.execute("INSERT OR IGNORE INTO deliveries VALUES (?,?)",
                          (delivery_id, time.time()))
    await c.commit()
    return cur.rowcount == 0  # 0 rows inserted == already seen


# ---- findings ----

async def finding_exists(fingerprint: str) -> bool:
    c = await db()
    return await (await c.execute("SELECT 1 FROM findings WHERE fingerprint=?",
                                  (fingerprint,))).fetchone() is not None


async def save_finding(f: dict, issue_number: int | None):
    c = await db()
    await c.execute(
        "INSERT OR IGNORE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (f["fingerprint"], f.get("source", "local"), f["ecosystem"], f["package"],
         f["installed"], f.get("fix_version"), json.dumps(f["advisories"]),
         f["severity"], int(f["auto_fixable"]), issue_number, time.time()))
    await c.commit()


async def finding_issue(fingerprint: str) -> int | None:
    c = await db()
    row = await (await c.execute("SELECT issue_number FROM findings WHERE fingerprint=?",
                                 (fingerprint,))).fetchone()
    return row["issue_number"] if row else None


# ---- queue ----

async def enqueue(issue_number: int):
    c = await db()
    await c.execute("INSERT OR IGNORE INTO queue VALUES (?,?)", (issue_number, time.time()))
    await c.commit()


async def dequeue_batch(n: int) -> list[int]:
    c = await db()
    rows = await (await c.execute(
        "SELECT issue_number FROM queue ORDER BY enqueued_at LIMIT ?", (n,))).fetchall()
    nums = [r["issue_number"] for r in rows]
    if nums:
        await c.execute(f"DELETE FROM queue WHERE issue_number IN ({','.join('?'*len(nums))})", nums)
        await c.commit()
    return nums


async def queue_depth() -> int:
    c = await db()
    return (await (await c.execute("SELECT COUNT(*) n FROM queue")).fetchone())["n"]


# ---- runs ----

async def create_run(issue_number: int, fingerprint: str | None,
                     session_id: str, session_url: str) -> int:
    now = time.time()
    c = await db()
    cur = await c.execute(
        "INSERT INTO runs (issue_number, fingerprint, session_id, session_url, state,"
        " created_at, updated_at) VALUES (?,?,?,?,'dispatched',?,?)",
        (issue_number, fingerprint, session_id, session_url, now, now))
    await c.commit()
    return cur.lastrowid


async def update_run(run_id: int, **fields):
    fields["updated_at"] = time.time()
    if fields.get("state") in ("done", "blocked", "failed", "timeout") :
        fields.setdefault("finished_at", time.time())
    if fields.get("state") == "merged":
        fields.setdefault("merged_at", time.time())
    cols = ", ".join(f"{k}=?" for k in fields)
    c = await db()
    await c.execute(f"UPDATE runs SET {cols} WHERE id=?", (*fields.values(), run_id))
    await c.commit()


async def active_runs() -> list[dict]:
    c = await db()
    rows = await (await c.execute(f"SELECT * FROM runs WHERE {ACTIVE_SQL}")).fetchall()
    return [dict(r) for r in rows]


async def active_count() -> int:
    c = await db()
    return (await (await c.execute(f"SELECT COUNT(*) n FROM runs WHERE {ACTIVE_SQL}")).fetchone())["n"]


async def run_for_issue(issue_number: int) -> dict | None:
    c = await db()
    r = await (await c.execute("SELECT * FROM runs WHERE issue_number=? ORDER BY id DESC LIMIT 1",
                               (issue_number,))).fetchone()
    return dict(r) if r else None


async def run_by_id(run_id: int) -> dict | None:
    c = await db()
    r = await (await c.execute("SELECT * FROM runs WHERE id=?", (run_id,))).fetchone()
    return dict(r) if r else None


async def run_for_pr(pr_url: str) -> dict | None:
    c = await db()
    r = await (await c.execute("SELECT * FROM runs WHERE pr_url=? ORDER BY id DESC LIMIT 1",
                               (pr_url,))).fetchone()
    return dict(r) if r else None


async def runs_awaiting_review() -> list[dict]:
    c = await db()
    rows = await (await c.execute(
        "SELECT * FROM runs WHERE review_status IN ('requested','pending','running')")).fetchall()
    return [dict(r) for r in rows]


async def all_runs() -> list[dict]:
    c = await db()
    return [dict(r) for r in await (await c.execute("SELECT * FROM runs ORDER BY id DESC")).fetchall()]


# ---- metrics ----

async def metrics() -> dict:
    c = await db()

    async def one(sql, *args):
        return dict(await (await c.execute(sql, args)).fetchone())

    f = await one("SELECT COUNT(*) total, COALESCE(SUM(auto_fixable),0) auto,"
                  " COUNT(issue_number) issues FROM findings")
    by_state = {r["state"]: r["n"] for r in
                await (await c.execute("SELECT state, COUNT(*) n FROM runs GROUP BY state")).fetchall()}
    done = by_state.get("done", 0) + by_state.get("merged", 0)
    terminal = sum(by_state.get(s, 0) for s in TERMINAL)
    prs = (await one("SELECT COUNT(*) n FROM runs WHERE pr_url IS NOT NULL"))["n"]
    reviews = (await one("SELECT COUNT(*) n FROM runs WHERE review_status IN ('approved','completed')"))["n"]
    heal = await one("SELECT COALESCE(SUM(revisions),0) rounds,"
                     " COUNT(CASE WHEN revisions>0 THEN 1 END) revised FROM runs")
    acus = (await one("SELECT COALESCE(SUM(acus),0) s FROM runs"))["s"]
    ttd = (await one("SELECT AVG(finished_at-created_at) a FROM runs"
                     " WHERE state IN ('done','merged') AND finished_at IS NOT NULL"))["a"]
    recent = [dict(r) for r in await (await c.execute(
        "SELECT ts, kind, detail FROM events ORDER BY id DESC LIMIT 30")).fetchall()]
    return {
        "findings_total": f["total"],
        "findings_auto_fixable": f["auto"],
        "issues_filed": f["issues"],
        "sessions_total": sum(by_state.values()),
        "sessions_by_state": by_state,
        "prs_opened": prs,
        "prs_merged": by_state.get("merged", 0),
        "reviews_completed": reviews,
        "self_heal_rounds": heal["rounds"],
        "runs_revised": heal["revised"],
        "queue_depth": await queue_depth(),
        "success_rate": round(done / terminal, 3) if terminal else None,
        "avg_minutes_to_done": round(ttd / 60, 1) if ttd else None,
        "total_acus": round(acus, 2),
        "recent_events": recent,
    }
