"""SQLite-хранилище: кейсы, лента шагов агента, audit-лог вызовов инструментов, кэш блокчейн-API."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

from .config import ROOT_DIR, settings

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id          TEXT PRIMARY KEY,
    mode        TEXT NOT NULL,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL,
    created_at  REAL NOT NULL,
    finished_at REAL,
    input_json  TEXT,
    result_json TEXT
);
CREATE TABLE IF NOT EXISTS events (
    case_id TEXT NOT NULL,
    seq     INTEGER NOT NULL,
    body    TEXT NOT NULL,
    PRIMARY KEY (case_id, seq)
);
CREATE TABLE IF NOT EXISTS audit_log (
    case_id      TEXT NOT NULL,
    tool_call_id TEXT NOT NULL,
    body         TEXT NOT NULL,
    PRIMARY KEY (case_id, tool_call_id)
);
CREATE TABLE IF NOT EXISTS api_cache (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


SEED_CACHE = ROOT_DIR / "backend" / "demo_data" / "llm_cache.json"


def init_db() -> None:
    with _lock, connect() as c:
        c.executescript(SCHEMA)
    seed_cache()


def seed_cache(path=None) -> int:
    """Записанные ответы модели для демо-кейсов: на свежем сервере (деплой) демо воспроизводятся
    из кэша за секунды, без расхода бесплатной квоты. Существующие записи не трогаем."""
    from pathlib import Path
    path = Path(path) if path else SEED_CACHE
    if not path.exists():
        return 0
    rows = json.loads(path.read_text(encoding="utf-8"))
    with _lock, connect() as c:
        before = c.total_changes
        c.executemany("INSERT OR IGNORE INTO api_cache(key, value, created_at) VALUES (?,?,?)",
                      [(k, v, t) for k, (v, t) in rows.items()])
        return c.total_changes - before


def create_case(case_id: str, mode: str, title: str, input_data: dict) -> None:
    with _lock, connect() as c:
        c.execute(
            "INSERT INTO cases(id, mode, title, status, created_at, input_json) VALUES (?,?,?,?,?,?)",
            (case_id, mode, title, "running", time.time(), json.dumps(input_data, ensure_ascii=False)),
        )


def finish_case(case_id: str, status: str, result: dict | None) -> None:
    with _lock, connect() as c:
        c.execute(
            "UPDATE cases SET status=?, finished_at=?, result_json=? WHERE id=?",
            (status, time.time(), json.dumps(result, ensure_ascii=False, default=str) if result else None, case_id),
        )


def add_event(case_id: str, seq: int, event: dict) -> None:
    with _lock, connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO events(case_id, seq, body) VALUES (?,?,?)",
            (case_id, seq, json.dumps(event, ensure_ascii=False, default=str)),
        )


def add_audit(case_id: str, tool_call_id: str, record: dict) -> None:
    with _lock, connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO audit_log(case_id, tool_call_id, body) VALUES (?,?,?)",
            (case_id, tool_call_id, json.dumps(record, ensure_ascii=False, default=str)),
        )


def list_cases(limit: int = 50) -> list[dict]:
    with connect() as c:
        rows = c.execute(
            "SELECT id, mode, title, status, created_at, finished_at FROM cases ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_case(case_id: str) -> dict | None:
    with connect() as c:
        row = c.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["input"] = json.loads(d.pop("input_json") or "null")
        d["result"] = json.loads(d.pop("result_json") or "null")
        evs = c.execute("SELECT body FROM events WHERE case_id=? ORDER BY seq", (case_id,)).fetchall()
        d["events"] = [json.loads(e["body"]) for e in evs]
        aud = c.execute("SELECT body FROM audit_log WHERE case_id=? ORDER BY tool_call_id", (case_id,)).fetchall()
        d["audit"] = [json.loads(a["body"]) for a in aud]
    return d


# ---------------- API cache ----------------

def cache_get(key: str, max_age: float | None = None) -> Any | None:
    with connect() as c:
        row = c.execute("SELECT value, created_at FROM api_cache WHERE key=?", (key,)).fetchone()
    if not row:
        return None
    if max_age is not None and time.time() - row["created_at"] > max_age:
        return None
    return json.loads(row["value"])


def cache_put(key: str, value: Any) -> None:
    with _lock, connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO api_cache(key, value, created_at) VALUES (?,?,?)",
            (key, json.dumps(value, ensure_ascii=False, default=str), time.time()),
        )
