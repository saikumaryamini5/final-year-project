"""
config.py - Application Configuration
Cybersecurity Digital Forensics Investigation Platform
================================================================================
ForensicChain Enterprise Edition — Version 7.1.0
================================================================================
"""
import os
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

# Base directory of the project (always absolute — never CWD-dependent)
BASE_DIR = Path(__file__).resolve().parent

# Ensure .env is loaded if present
_env_path = BASE_DIR / ".env"
if _env_path.exists():
    load_dotenv(dotenv_path=_env_path, override=False)

# Default instance directory (absolute path)
_DEFAULT_INSTANCE_DIR = BASE_DIR / "instance"
_DEFAULT_DB_PATH      = _DEFAULT_INSTANCE_DIR / "forensics.db"


def _resolve_db_uri(env_value: str, default_abs_path: Path) -> str:
    """
    Safely resolve the SQLAlchemy database URI.

    Rules:
    - If env_value is not set:          use the absolute default path.
    - If env_value is 'sqlite:////...'  (4-slash absolute): use as-is.
    - If env_value is 'sqlite:///...'   (3-slash relative): rewrite to
      absolute by resolving the relative part against BASE_DIR, so the
      database is always found regardless of the working directory at startup.
    - Non-SQLite URIs (PostgreSQL, etc.): pass through unchanged.
    """
    if not env_value:
        return f"sqlite:///{default_abs_path}"

    if env_value.startswith("sqlite:////"):
        # Already absolute (4-slash form) — use as-is
        return env_value

    if env_value.startswith("sqlite:///"):
        rel = env_value[len("sqlite:///"):]
        candidate = Path(rel)
        if candidate.is_absolute():
            # Edge case: Windows absolute path after three slashes (e.g. C:\...)
            return env_value
        # Relative path — resolve against BASE_DIR, NOT CWD
        abs_path = (BASE_DIR / rel).resolve()
        return f"sqlite:///{abs_path}"

    # PostgreSQL, MySQL, etc. — return unchanged
    return env_value


class Config:
    """Base configuration class with shared settings."""

    # Flask secret key - change this in production!
    SECRET_KEY = os.environ.get("SECRET_KEY", "forensics-dev-secret-key-change-in-production")

    # -------------------------------------------------------------------------
    # Database: always resolve to an absolute path so the app starts correctly
    # regardless of which working directory the launcher uses.
    # -------------------------------------------------------------------------
    SQLALCHEMY_DATABASE_URI = _resolve_db_uri(
        os.environ.get("DATABASE_URL", ""),
        _DEFAULT_DB_PATH,
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Upload configuration
    UPLOAD_FOLDER = BASE_DIR / "app" / "uploads"
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB max upload size

    # Allowed file extensions for evidence uploads
    ALLOWED_EXTENSIONS = {
        "txt", "pdf", "png", "jpg", "jpeg", "gif",
        "csv", "json", "xml", "log", "eml", "msg",
        "zip", "tar", "gz", "pcap", "db", "sqlite"
    }

    # Application metadata
    APP_NAME = "ForensicChain"
    APP_VERSION = "7.1.0"
    APP_DESCRIPTION = (
        "Enterprise Digital Forensics Platform with Zero-Trust Access Control, "
        "Email OTP Two-Step Verification, Tamper-Evident Audit Ledger, "
        "Cryptographic Chain-of-Custody, and Verifiable Report Authentication"
    )
    ORGANIZATION = "Corporate Insider Threat Investigation Unit"

    # Pagination
    ITEMS_PER_PAGE = 20

    # Session & Security Settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    WTF_CSRF_ENABLED = True

    # Email & Two-Step OTP Verification Configuration
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "")
    MAIL_PORT = int(os.environ.get("MAIL_PORT", 587))
    MAIL_USE_TLS = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_DEFAULT_SENDER = os.environ.get("MAIL_DEFAULT_SENDER", "no-reply@forensicchain.local")
    OTP_EXPIRY_SECONDS = int(os.environ.get("OTP_EXPIRY_SECONDS", 300))
    MAIL_BACKEND = os.environ.get("MAIL_BACKEND", "smtp")

    # Cryptographic Signing & Backup Paths (outside source control)
    SIGNING_KEY_PATH = BASE_DIR / "instance" / "keys" / "report_signing_key.pem"
    VERIFYING_KEY_PATH = BASE_DIR / "instance" / "keys" / "report_verifying_key.pem"
    BACKUP_FOLDER = BASE_DIR / "instance" / "backups"


class DevelopmentConfig(Config):
    """Development configuration."""
    DEBUG = True
    TESTING = False


class TestingConfig(Config):
    """Testing configuration."""
    DEBUG = True
    TESTING = True
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///:memory:")
    WTF_CSRF_ENABLED = False
    ENFORCE_STRICT_AUTH = False
    MAIL_BACKEND = "testing"


class ProductionConfig(Config):
    """Production configuration."""
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"


# Configuration mapping
config_map = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
