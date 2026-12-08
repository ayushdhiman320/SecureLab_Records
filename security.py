"""Security helpers for SecureLab Records.

Contains the central security_level() gate, authentication helpers,
role/ownership checks, upload handling, search, and integrity verification
with explicit LOW vs HIGH branches.
"""

import hashlib
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import bcrypt
from flask import abort, request, session
from flask_login import current_user
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from config import Config

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
SEARCH_RE = re.compile(r"^[A-Za-z0-9 _.-]{0,64}$")
LOCKOUT_THRESHOLD = 5
LOCKOUT_MINUTES = 15

# Configure file logger for HIGH mode audit trail
Config.LOG_DIR.mkdir(parents=True, exist_ok=True)
_audit_file_logger = logging.getLogger("securelab.audit")
if not _audit_file_logger.handlers:
    _audit_file_logger.setLevel(logging.INFO)
    _handler = logging.FileHandler(Config.AUDIT_LOG_PATH, encoding="utf-8")
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _audit_file_logger.addHandler(_handler)


def is_low_allowed() -> bool:
    """Return True only when ALLOW_LOW_SECURITY=true in the environment."""
    return os.getenv("ALLOW_LOW_SECURITY", "").lower() == "true"


def security_level() -> str:
    """Return the active security level ('low' or 'high').

    Hard rule: If ALLOW_LOW_SECURITY is not 'true', always force 'high'
    regardless of session, query string, or cookie values.
    """
    if os.getenv("ALLOW_LOW_SECURITY", "").lower() != "true":
        return "high"
    level = session.get("level", "high")
    return "low" if level == "low" else "high"


def validate_username(username: str) -> bool:
    """Allow-list check for usernames in HIGH mode."""
    return bool(USERNAME_RE.match(username or ""))


def validate_search_query(query: str) -> bool:
    """Allow-list check for search terms in HIGH mode."""
    return bool(SEARCH_RE.match(query or ""))


def validate_password_policy(password: str) -> tuple[bool, str]:
    """Enforce password complexity in HIGH mode (min 8 chars, upper, lower, digit, symbol)."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one symbol."
    return True, ""


def write_audit_log(
    db,
    action: str,
    detail: str = "",
    user_id: int | None = None,
    username: str | None = None,
    force_high: bool = False,
) -> None:
    """Record an audit event to both audit_log table and logs/audit.log in HIGH mode."""
    if not force_high and security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): No audit logging
        return

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ip = request.remote_addr or "unknown"
    if username is None and current_user.is_authenticated:
        user_id = current_user.id
        username = current_user.username

    db.execute(
        """
        INSERT INTO audit_log (timestamp, user_id, username, action, ip, detail)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (ts, user_id, username or "anonymous", action, ip, detail),
    )
    db.commit()

    _audit_file_logger.info(
        "%s | action=%s | user=%s (id=%s) | ip=%s | detail=%s",
        ts,
        action,
        username or "anonymous",
        user_id,
        ip,
        detail,
    )


def hash_password(plain_password: str) -> str:
    """Hash a password according to the active security level."""
    if security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Plain-text passwords - stored unhashed
        return plain_password
    # FIX (HIGH MODE): bcrypt hashing with per-user salt
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, stored_password: str) -> bool:
    """Verify a password against the stored credential."""
    if security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Plain-text password comparison
        return plain_password == stored_password
    # FIX (HIGH MODE): Constant-time bcrypt verification
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), stored_password.encode("utf-8"))
    except ValueError:
        return False


def is_account_locked(user_row) -> bool:
    """Return True if the user is currently locked out in HIGH mode."""
    if security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): No brute-force lockout
        return False
    locked_until = user_row["locked_until"]
    if not locked_until:
        return False
    try:
        until_dt = datetime.fromisoformat(locked_until)
        if until_dt.tzinfo is None:
            until_dt = until_dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) < until_dt
    except ValueError:
        return False


def record_failed_login(db, user_row) -> None:
    """Increment failed_attempts and lock the account after threshold in HIGH mode."""
    if security_level() == "low":
        return
    # FIX (HIGH MODE): Account lockout after 5 failed attempts for 15 minutes
    attempts = (user_row["failed_attempts"] or 0) + 1
    locked_until = None
    if attempts >= LOCKOUT_THRESHOLD:
        locked_until = (datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
    db.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (attempts, locked_until, user_row["id"]),
    )
    db.commit()


def reset_failed_logins(db, user_id: int) -> None:
    """Clear failed login counter and lockout timestamp after successful login."""
    if security_level() == "low":
        return
    db.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    db.commit()


def role_required(*roles: str):
    """Enforce role-based access control in HIGH mode; bypassed in LOW mode."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if security_level() == "low":
                # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Broken Access Control - no role check
                return func(*args, **kwargs)
            # FIX (HIGH MODE): Enforce role check and return 403 on denial
            if not current_user.is_authenticated or current_user.role not in roles:
                abort(403)
            return func(*args, **kwargs)

        return wrapper

    return decorator


def check_ownership(db, record_id: int, user):
    """Fetch a record, enforcing ownership/assignment rules in HIGH mode only."""
    if security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): IDOR - any authenticated user can view any record
        return db.execute(
            """
            SELECT r.*, u.username AS student_username, u.full_name AS student_name,
                   g.username AS graded_by_username
            FROM records r
            JOIN users u ON r.student_id = u.id
            LEFT JOIN users g ON r.graded_by = g.id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()

    # FIX (HIGH MODE): Enforce ownership in SQL (student=own, faculty=assigned, admin=all)
    if user.role == "admin":
        return db.execute(
            """
            SELECT r.*, u.username AS student_username, u.full_name AS student_name,
                   g.username AS graded_by_username
            FROM records r
            JOIN users u ON r.student_id = u.id
            LEFT JOIN users g ON r.graded_by = g.id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()
    if user.role == "faculty":
        return db.execute(
            """
            SELECT r.*, u.username AS student_username, u.full_name AS student_name,
                   g.username AS graded_by_username
            FROM records r
            JOIN users u ON r.student_id = u.id
            JOIN assignments a ON a.student_id = r.student_id
            LEFT JOIN users g ON r.graded_by = g.id
            WHERE r.id = ? AND a.faculty_id = ?
            """,
            (record_id, user.id),
        ).fetchone()
    return db.execute(
        """
        SELECT r.*, u.username AS student_username, u.full_name AS student_name,
               g.username AS graded_by_username
        FROM records r
        JOIN users u ON r.student_id = u.id
        LEFT JOIN users g ON r.graded_by = g.id
        WHERE r.id = ? AND r.student_id = ?
        """,
        (record_id, user.id),
    ).fetchone()


def save_upload(file_storage: FileStorage) -> tuple[str, str, str]:
    """Save an uploaded file and return (stored_filename, original_name, sha256).

    Raises ValueError on validation/sandbox errors.
    """
    raw_name = file_storage.filename or ""
    if not raw_name:
        raise ValueError("No file selected.")

    data = file_storage.read()
    digest = hashlib.sha256(data).hexdigest()

    if security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): Unrestricted file upload
        # No extension check, no size check, and raw filename allows path traversal
        # (e.g. ../evil.txt) within the uploads_low/ sandbox directory.
        sandbox_root = Config.LOW_UPLOAD_DIR.resolve()
        submissions_dir = sandbox_root / "files" / "student"
        submissions_dir.mkdir(parents=True, exist_ok=True)

        target_path = (submissions_dir / raw_name).resolve()
        # Safety limit: never allow writing outside the dedicated uploads_low/ sandbox
        if not target_path.is_relative_to(sandbox_root):
            raise ValueError("Path traversal blocked outside uploads_low/ sandbox.")

        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(data)
        stored_rel = target_path.relative_to(sandbox_root).as_posix()
        return stored_rel, raw_name, digest

    # FIX (HIGH MODE): Extension allow-list, 2 MB limit, secure_filename, UUID name
    if len(data) > Config.MAX_UPLOAD_BYTES:
        raise ValueError("File exceeds the 2 MB size limit.")

    safe_original = secure_filename(raw_name)
    if "." not in safe_original:
        raise ValueError("File must have an allowed extension (pdf, txt, png).")

    ext = safe_original.rsplit(".", 1)[1].lower()
    if ext not in Config.ALLOWED_EXTENSIONS:
        raise ValueError("Invalid file type. Allowed extensions: pdf, txt, png.")

    stored_name = f"{uuid.uuid4().hex}.{ext}"
    Config.HIGH_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    target_path = (Config.HIGH_UPLOAD_DIR / stored_name).resolve()
    target_path.write_bytes(data)
    return stored_name, safe_original, digest


def get_upload_path(stored_filename: str, level: str | None = None) -> Path:
    """Resolve the filesystem path for a stored upload in the given mode."""
    active_level = level or security_level()
    base_dir = Config.LOW_UPLOAD_DIR if active_level == "low" else Config.HIGH_UPLOAD_DIR
    return (base_dir / stored_filename).resolve()


def verify_record_integrity(record_row) -> str:
    """Recompute SHA-256 of the stored file and return 'OK', 'MISMATCH', or 'MISSING'."""
    file_path = get_upload_path(record_row["filename"])
    if not file_path.is_file():
        return "MISSING"
    current_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()
    return "OK" if current_hash == record_row["sha256"] else "MISMATCH"


def run_search(db, student_id: int, query_text: str) -> list:
    """Search a student's lab records in LOW (SQLi) or HIGH (parameterized) mode."""
    if security_level() == "low":
        # INTENTIONAL VULNERABILITY (LOW MODE ONLY): SQL injection in record search
        # Concatenating query_text allows UNION SELECT to dump the users table.
        sql = (
            "SELECT id, title, original_name, uploaded_at, marks "
            f"FROM records WHERE student_id = {student_id} "
            f"AND title LIKE '%{query_text}%'"
        )
        return db.execute(sql).fetchall()

    # FIX (HIGH MODE): Allow-list validation + parameterized LIKE query
    if not validate_search_query(query_text):
        raise ValueError("Search query contains invalid characters (allowed: letters, numbers, space, _, ., -).")

    like_term = f"%{query_text}%"
    return db.execute(
        """
        SELECT id, title, original_name, uploaded_at, marks
        FROM records
        WHERE student_id = ? AND (title LIKE ? OR original_name LIKE ?)
        ORDER BY id DESC
        """,
        (student_id, like_term, like_term),
    ).fetchall()
