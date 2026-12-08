"""SQLite database connection helper.

Routes queries to lab_low.db or lab_high.db based on the active security level
so plain-text passwords (LOW) and bcrypt hashes (HIGH) never mix.
"""

import sqlite3
from pathlib import Path

from flask import g

from config import Config
from security import security_level


def get_db_path(level: str | None = None) -> Path:
    """Return the SQLite file path for the given (or active) security level."""
    active_level = level or security_level()
    if active_level == "low":
        return Config.LOW_DB_PATH
    return Config.HIGH_DB_PATH


def get_db(level: str | None = None) -> sqlite3.Connection:
    """Return a per-request SQLite connection with dict-like Row access."""
    active_level = level or security_level()
    db_key = f"db_{active_level}"
    if db_key not in g:
        conn = sqlite3.connect(get_db_path(active_level))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        setattr(g, db_key, conn)
    return getattr(g, db_key)


def close_db(exception: BaseException | None = None) -> None:
    """Close any open database connections at the end of the request."""
    for db_key in ("db_low", "db_high"):
        conn = g.pop(db_key, None)
        if conn is not None:
            conn.close()
