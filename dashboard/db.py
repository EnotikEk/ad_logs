"""Хранилище событий и состояния контроллеров домена (SQLite)."""
import sqlite3
import threading
from contextlib import contextmanager

import config

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    dc        TEXT NOT NULL,
    record_id INTEGER NOT NULL,
    event_id  INTEGER NOT NULL,
    time      TEXT NOT NULL,
    category  TEXT NOT NULL,
    title     TEXT NOT NULL,
    severity  TEXT NOT NULL,
    user      TEXT,
    actor     TEXT,
    target    TEXT,
    computer  TEXT,
    ip        TEXT,
    details   TEXT,
    UNIQUE (dc, record_id)
);
CREATE INDEX IF NOT EXISTS ix_events_time ON events (time);
CREATE INDEX IF NOT EXISTS ix_events_user ON events (user);

CREATE TABLE IF NOT EXISTS dc_status (
    name       TEXT PRIMARY KEY,
    host       TEXT,
    online     INTEGER,
    winrm      INTEGER,
    last_poll  TEXT,
    last_event TEXT,
    error      TEXT,
    health     TEXT
);
"""

EVENT_COLUMNS = ("dc", "record_id", "event_id", "time", "category", "title",
                 "severity", "user", "actor", "target", "computer", "ip", "details")


@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init():
    with connect() as conn:
        conn.executescript(SCHEMA)


def insert_events(rows: list[dict]) -> int:
    if not rows:
        return 0
    sql = (f"INSERT OR IGNORE INTO events ({', '.join(EVENT_COLUMNS)}) "
           f"VALUES ({', '.join('?' * len(EVENT_COLUMNS))})")
    with _lock, connect() as conn:
        before = conn.total_changes
        conn.executemany(sql, [tuple(r[c] for c in EVENT_COLUMNS) for r in rows])
        return conn.total_changes - before


def clear_events():
    with _lock, connect() as conn:
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM dc_status")


def save_dc_status(name: str, **fields):
    cols = ["name", *fields]
    sql = (f"INSERT INTO dc_status ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))}) "
           f"ON CONFLICT(name) DO UPDATE SET {', '.join(f'{c}=excluded.{c}' for c in fields)}")
    with _lock, connect() as conn:
        conn.execute(sql, (name, *fields.values()))


def delete_logons_of(accounts: set[str]) -> int:
    """Удаляет ранее собранные успешные входы указанных учёток (4624, 4672)."""
    if not accounts:
        return 0
    marks = ", ".join("?" * len(accounts))
    with _lock, connect() as conn:
        cur = conn.execute(f"DELETE FROM events WHERE event_id IN (4624, 4672) "
                           f"AND lower(user) IN ({marks})", list(accounts))
        return cur.rowcount


def dc_statuses() -> list[dict]:
    with connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM dc_status ORDER BY name")]


def last_event_time(dc: str) -> str | None:
    with connect() as conn:
        row = conn.execute("SELECT MAX(time) AS t FROM events WHERE dc = ?", (dc,)).fetchone()
        return row["t"]


def query(sql: str, params: list | tuple = ()) -> list[dict]:
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, params)]
