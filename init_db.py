"""Database initialization and dummy data seeding script.

Creates both lab_low.db and lab_high.db with the exact same schema.
Usage:
    python init_db.py           # Create tables and seed if empty
    python init_db.py --reset   # Drop/recreate both DBs and reset sample files
"""

import argparse
import hashlib
import shutil
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

import bcrypt

from config import Config

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('student', 'faculty', 'admin')),
    full_name TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    must_change_password INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    faculty_id INTEGER NOT NULL,
    student_id INTEGER NOT NULL,
    FOREIGN KEY (faculty_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE (faculty_id, student_id)
);

CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    filename TEXT NOT NULL,
    original_name TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    marks INTEGER,
    remarks TEXT,
    graded_by INTEGER,
    FOREIGN KEY (student_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (graded_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    ip TEXT,
    detail TEXT
);
"""

# Dummy seed users only (never real names, IDs, or passwords)
SEED_USERS = [
    ("admin1", "Test@123", "admin", "Alex Admin"),
    ("faculty1", "Test@123", "faculty", "Dr. Priya Faculty"),
    ("faculty2", "Test@123", "faculty", "Prof. Sam Faculty"),
    ("student1", "Test@123", "student", "Asha Student"),
    ("student2", "Test@123", "student", "Ben Student"),
    ("student3", "Test@123", "student", "Cara Student"),
    ("student4", "Test@123", "student", "Dev Student"),
]

# Faculty-to-student assignments (by username)
SEED_ASSIGNMENTS = [
    ("faculty1", "student1"),
    ("faculty1", "student2"),
    ("faculty2", "student3"),
    ("faculty2", "student4"),
]

# Sample lab records with small dummy text content
SEED_RECORDS = [
    {
        "student": "student1",
        "title": "Lab 01: Linux File Permissions",
        "original_name": "lab01_permissions.txt",
        "content": "Dummy lab record for student1.\nTopic: chmod, chown, and umask basics.\n",
        "marks": 88,
        "remarks": "Clear explanation of permission bits.",
        "graded_by": "faculty1",
    },
    {
        "student": "student1",
        "title": "Lab 02: SQL Injection Basics",
        "original_name": "lab02_sqli_notes.txt",
        "content": "Dummy lab record for student1.\nTopic: Parameterized queries vs string concatenation.\n",
        "marks": None,
        "remarks": None,
        "graded_by": None,
    },
    {
        "student": "student2",
        "title": "Lab 01: Process Isolation",
        "original_name": "lab01_processes.txt",
        "content": "Dummy lab record for student2.\nTopic: Observing UID/GID separation in Linux.\n",
        "marks": 92,
        "remarks": "Well-structured observations.",
        "graded_by": "faculty1",
    },
    {
        "student": "student3",
        "title": "Lab 01: Network Reconnaissance",
        "original_name": "lab01_net_scan.txt",
        "content": "Dummy lab record for student3.\nTopic: Localhost port inspection with ss and netstat.\n",
        "marks": 85,
        "remarks": "Good summary; include service versions next time.",
        "graded_by": "faculty2",
    },
    {
        "student": "student4",
        "title": "Lab 02: Cross-Site Scripting Demo",
        "original_name": "lab02_xss_report.txt",
        "content": "Dummy lab record for student4.\nTopic: Output encoding and Content-Security-Policy.\n",
        "marks": None,
        "remarks": None,
        "graded_by": None,
    },
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _clean_upload_dir(upload_dir: Path) -> None:
    """Remove generated files in an upload directory while preserving .gitkeep."""
    upload_dir.mkdir(parents=True, exist_ok=True)
    for item in upload_dir.iterdir():
        if item.name == ".gitkeep":
            continue
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()


def _init_single_db(db_path: Path, upload_dir: Path, mode: str, reset: bool) -> None:
    """Create schema and seed dummy data for one database ('low' or 'high')."""
    if reset and db_path.exists():
        db_path.unlink()
    if reset:
        _clean_upload_dir(upload_dir)
    else:
        upload_dir.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA_SQL)

    existing_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing_count > 0:
        conn.commit()
        conn.close()
        print(f"[{mode.upper()}] {db_path.name} already seeded (use --reset to rebuild).")
        return

    # Insert users: plain text in LOW mode, bcrypt hash in HIGH mode
    user_ids: dict[str, int] = {}
    for username, plain_pw, role, full_name in SEED_USERS:
        if mode == "low":
            # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Plain-text passwords - stored unhashed for demo
            stored_pw = plain_pw
        else:
            # FIX (HIGH MODE): bcrypt hashing with per-user salt
            stored_pw = bcrypt.hashpw(plain_pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

        cur = conn.execute(
            """
            INSERT INTO users (username, password, role, full_name, active, failed_attempts, locked_until, must_change_password)
            VALUES (?, ?, ?, ?, 1, 0, NULL, 0)
            """,
            (username, stored_pw, role, full_name),
        )
        user_ids[username] = cur.lastrowid

    # Insert faculty-student assignments
    for faculty_uname, student_uname in SEED_ASSIGNMENTS:
        conn.execute(
            "INSERT INTO assignments (faculty_id, student_id) VALUES (?, ?)",
            (user_ids[faculty_uname], user_ids[student_uname]),
        )

    # Insert sample records and write dummy text files
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    for rec in SEED_RECORDS:
        content_bytes = rec["content"].encode("utf-8")
        digest = _sha256_bytes(content_bytes)
        if mode == "low":
            stored_filename = f"{rec['student']}_{rec['original_name']}"
        else:
            stored_filename = f"{uuid.uuid4().hex}.txt"

        (upload_dir / stored_filename).write_bytes(content_bytes)
        graded_by_id = user_ids[rec["graded_by"]] if rec["graded_by"] else None

        conn.execute(
            """
            INSERT INTO records (student_id, title, filename, original_name, uploaded_at, sha256, marks, remarks, graded_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_ids[rec["student"]],
                rec["title"],
                stored_filename,
                rec["original_name"],
                now_iso,
                digest,
                rec["marks"],
                rec["remarks"],
                graded_by_id,
            ),
        )

    conn.commit()
    conn.close()
    print(f"[{mode.upper()}] Created and seeded {db_path.name} ({len(SEED_USERS)} users, {len(SEED_RECORDS)} records).")


def init_all(reset: bool = False) -> None:
    """Initialize both lab_low.db and lab_high.db."""
    Config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    _init_single_db(Config.LOW_DB_PATH, Config.LOW_UPLOAD_DIR, mode="low", reset=reset)
    _init_single_db(Config.HIGH_DB_PATH, Config.HIGH_UPLOAD_DIR, mode="high", reset=reset)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Initialize SecureLab Records SQLite databases.")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Drop and recreate both databases and reset sample upload files.",
    )
    args = parser.parse_args()
    init_all(reset=args.reset)
