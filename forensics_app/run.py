"""
run.py - Application Entry Point
Cybersecurity Digital Forensics Investigation Platform

Usage:
    python run.py
"""
import os
from app import create_app

# Determine environment from environment variable (default: development)
env = os.environ.get("FLASK_ENV", "development")
app = create_app(env)

if __name__ == "__main__":
    print("=" * 60)
    print("  ForensicChain - Digital Forensics Investigation Platform")
    print("  Phase 7 - Advanced Security Audit, Zero-Trust Architecture & Forensic Reliability")
    print("  Version: 7.0.0")
    print("=" * 60)
    print(f"  Environment : {env}")
    print(f"  Debug Mode  : {app.debug}")
    print(f"  URL         : http://127.0.0.1:5000")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=True)
