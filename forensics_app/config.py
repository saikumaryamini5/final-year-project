"""
config.py - Application Configuration
Cybersecurity Digital Forensics Investigation Platform
================================================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
"""
import os
from datetime import timedelta
from pathlib import Path

# Base directory of the project
BASE_DIR = Path(__file__).resolve().parent

class Config:
    """Base configuration class with shared settings."""

    # Flask secret key - change this in production!
    SECRET_KEY = os.environ.get("SECRET_KEY", "forensics-dev-secret-key-change-in-production")

    # SQLite database stored in the instance folder
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR / 'instance' / 'forensics.db'}"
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
    APP_VERSION = "7.0.0 (Phase 7)"
    APP_DESCRIPTION = (
        "Enterprise Digital Forensics Platform with Zero-Trust Access Control, "
        "Tamper-Evident Audit Ledger, Cryptographic Chain-of-Custody, and Verifiable Report Authentication"
    )
    ORGANIZATION = "Corporate Insider Threat Investigation Unit"

    # Pagination
    ITEMS_PER_PAGE = 20

    # Session & Security Settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    WTF_CSRF_ENABLED = True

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
