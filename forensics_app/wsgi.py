"""
wsgi.py - Production WSGI Application Entry Point
Cybersecurity Digital Forensics Investigation Platform
======================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
Version 6.0.0

Usage:
  Windows:
    waitress-serve --listen=127.0.0.1:5000 wsgi:application
  Linux / Unix:
    gunicorn --workers=4 --bind=127.0.0.1:5000 wsgi:application
"""
import os
from app import create_app

# Determine environment from FLASK_ENV or default to production
env = os.environ.get("FLASK_ENV", "production")
application = create_app(env)

if __name__ == "__main__":
    print("=" * 60)
    print("  ForensicChain WSGI Production Runner")
    print("  Notice: Use Waitress or Gunicorn for production traffic.")
    print("=" * 60)
    try:
        from waitress import serve
        print("  Starting Waitress production WSGI server on http://127.0.0.1:5000 ...")
        serve(application, host="127.0.0.1", port=5000)
    except ImportError:
        print("  Waitress not installed. Starting fallback production server...")
        application.run(host="127.0.0.1", port=5000, debug=False)
