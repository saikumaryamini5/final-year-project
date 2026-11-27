"""
run.py - Application Entry Point
Cybersecurity Digital Forensics Investigation Platform

Usage:
    python run.py
"""
import os
from pathlib import Path
from dotenv import load_dotenv

# .env file load చేయి (ఉంటే) — config variables import అవుతాయి
_env_path = Path(__file__).resolve().parent / ".env"
if _env_path.exists():
    load_dotenv(dotenv_path=_env_path, override=False)

from app import create_app

# Determine environment from environment variable (default: development)
env = os.environ.get("FLASK_ENV", "development")
app = create_app(env)

if __name__ == "__main__":
    print("=" * 60)
    print("  ForensicChain - Digital Forensics Investigation Platform")
    print("  Enterprise Release — Zero-Trust & Cryptographic Custody")
    print("  Version: 7.1.0")
    print("=" * 60)
    print(f"  Environment : {env}")
    print(f"  Debug Mode  : {app.debug}")
    print(f"  SMTP Server : {app.config.get('MAIL_SERVER', '(not configured)')}")
    print(f"  Mail User   : {app.config.get('MAIL_USERNAME', '(not configured)')}")
    print(f"  OTP Expiry  : {app.config.get('OTP_EXPIRY_SECONDS', 300)}s")
    print(f"  URL         : http://127.0.0.1:5000")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=True)
