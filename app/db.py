import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS urls (
    id           INTEGER PRIMARY KEY,
    url          TEXT NOT NULL UNIQUE,      -- canonical form
    host         TEXT,
    first_seen   TEXT NOT NULL,
    last_scanned TEXT,
    scan_count   INTEGER NOT NULL DEFAULT 0,
    label        TEXT,                      -- latest verdict (copy, for fast lists)
    category     TEXT,
    score        INTEGER
);
CREATE TABLE IF NOT EXISTS scans (
    id         INTEGER PRIMARY KEY,
    url_id     INTEGER NOT NULL REFERENCES urls(id) ON DELETE CASCADE,
    scanned_at TEXT NOT NULL,
    label      TEXT, category TEXT, score INTEGER,
    flags      TEXT,                        -- JSON list
    reasons    TEXT,                        -- JSON list
    sources    TEXT,                        -- JSON: consolidated summary per source
    changes    TEXT                         -- JSON list: what changed vs the previous scan
);
CREATE INDEX IF NOT EXISTS idx_scans_url ON scans(url_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_urls_label ON urls(label);
"""


@contextmanager
def connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with connect() as c:
        c.executescript(SCHEMA)
