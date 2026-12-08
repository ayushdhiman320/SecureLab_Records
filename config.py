"""Application configuration loaded from environment variables."""

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

# Base project directory
BASE_DIR = Path(__file__).resolve().parent

# Load .env if present (local development convenience)
load_dotenv(BASE_DIR / ".env")


class Config:
    """Central configuration for SecureLab Records."""

    BASE_DIR = BASE_DIR

    # Read SECRET_KEY from environment; fall back to a dev-only key locally.
    SECRET_KEY = os.getenv("SECRET_KEY") or "dev-local-fallback-secret-key-do-not-deploy"

    # Low security mode is ONLY enabled when ALLOW_LOW_SECURITY=true
    ALLOW_LOW_SECURITY = os.getenv("ALLOW_LOW_SECURITY", "").lower() == "true"

    # SQLite database paths (kept strictly separate so plain-text and hashed passwords never mix)
    LOW_DB_PATH = BASE_DIR / "lab_low.db"
    HIGH_DB_PATH = BASE_DIR / "lab_high.db"

    # Upload directories
    LOW_UPLOAD_DIR = BASE_DIR / "uploads_low"
    HIGH_UPLOAD_DIR = BASE_DIR / "uploads_high"

    # Audit log file (HIGH mode)
    LOG_DIR = BASE_DIR / "logs"
    AUDIT_LOG_PATH = LOG_DIR / "audit.log"

    # HIGH mode upload constraints (enforced in HIGH mode)
    MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
    ALLOWED_EXTENSIONS = {"pdf", "txt", "png"}

    # HIGH mode session settings
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
