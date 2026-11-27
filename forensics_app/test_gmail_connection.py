"""
test_gmail_connection.py - Gmail SMTP Connection Tester
========================================================
ForensicChain v7.1.0

Usage:
    python test_gmail_connection.py

ఈ script run చేయడానికి ముందు .env లో Gmail credentials configure చేయి.
"""
import os
import sys
import smtplib
from pathlib import Path
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

# .env file నుంచి credentials load చేయి
try:
    from dotenv import load_dotenv
    env_path = Path(__file__).resolve().parent / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path, override=False)
        print(f"[OK] .env file loaded from: {env_path}")
    else:
        print("[WARNING] .env file found కాలేదు. Environment variables directly set చేయబడ్డాయి అని assume చేస్తున్నాం.")
except ImportError:
    print("[WARNING] python-dotenv install కాలేదు. pip install python-dotenv")

# Configuration read చేయి
MAIL_SERVER   = os.environ.get("MAIL_SERVER", "").strip()
MAIL_PORT     = int(os.environ.get("MAIL_PORT", 587))
MAIL_USE_TLS  = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"
MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "").strip()
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "").strip()
MAIL_SENDER   = os.environ.get("MAIL_DEFAULT_SENDER", MAIL_USERNAME)

print()
print("=" * 55)
print("  ForensicChain — Gmail SMTP Connection Test")
print("=" * 55)
print(f"  Server   : {MAIL_SERVER or '(NOT SET)'}")
print(f"  Port     : {MAIL_PORT}")
print(f"  TLS      : {MAIL_USE_TLS}")
print(f"  Username : {MAIL_USERNAME or '(NOT SET)'}")
print(f"  Password : {'*' * len(MAIL_PASSWORD) if MAIL_PASSWORD else '(NOT SET)'}")
print("=" * 55)

# Validation
if not MAIL_SERVER:
    print("\n[ERROR] MAIL_SERVER set కాలేదు.")
    print("        .env లో:  MAIL_SERVER=smtp.gmail.com")
    sys.exit(1)

if not MAIL_USERNAME:
    print("\n[ERROR] MAIL_USERNAME set కాలేదు.")
    print("        .env లో:  MAIL_USERNAME=your-email@gmail.com")
    sys.exit(1)

if not MAIL_PASSWORD:
    print("\n[ERROR] MAIL_PASSWORD set కాలేదు.")
    print("        .env లో:  MAIL_PASSWORD=your-16-char-app-password")
    sys.exit(1)

if "your-" in MAIL_PASSWORD or "password" in MAIL_PASSWORD.lower():
    print("\n[ERROR] MAIL_PASSWORD placeholder value ఉంది. Real App Password set చేయి.")
    sys.exit(1)

# Gmail App Password format check (16 chars, no spaces)
clean_pw = MAIL_PASSWORD.replace(" ", "")
if len(clean_pw) == 16 and MAIL_SERVER == "smtp.gmail.com":
    print("\n[OK] Gmail App Password format valid గా ఉంది (16 characters).")
elif MAIL_SERVER == "smtp.gmail.com" and len(clean_pw) != 16:
    print(f"\n[WARNING] Gmail App Password సాధారణంగా 16 characters ఉంటుంది. మీది: {len(clean_pw)} chars.")
    print("          Google Account -> Security -> App Passwords లో generate చేయి.")

print("\n[...] Gmail SMTP కి connect చేస్తున్నాం...")

try:
    if MAIL_PORT == 465:
        server = smtplib.SMTP_SSL(MAIL_SERVER, MAIL_PORT, timeout=15)
        print(f"[OK] SSL connection established: {MAIL_SERVER}:{MAIL_PORT}")
    else:
        server = smtplib.SMTP(MAIL_SERVER, MAIL_PORT, timeout=15)
        print(f"[OK] SMTP connection established: {MAIL_SERVER}:{MAIL_PORT}")
        if MAIL_USE_TLS:
            server.ehlo()
            server.starttls()
            server.ehlo()
            print("[OK] STARTTLS encryption activated.")

    print("[...] App Password తో authenticate చేస్తున్నాం...")
    server.login(MAIL_USERNAME, MAIL_PASSWORD)
    print("[OK] Gmail authentication SUCCESSFUL!")

    # Test email పంపాలా?
    print()
    test_to = input(f"  Test email పంపాలా? మీ email address enter చేయి (skip: Enter): ").strip()

    if test_to:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "[ForensicChain] Gmail SMTP Test - Connection Verified"
        msg["From"]    = MAIL_SENDER
        msg["To"]      = test_to

        text_body = (
            "ForensicChain Gmail SMTP Test\n\n"
            "ఈ email రావడం అంటే Gmail SMTP configuration successful గా పని చేస్తోంది.\n\n"
            "ForensicChain OTP emails ఇప్పుడు deliver అవుతాయి.\n\n"
            "— ForensicChain Security System"
        )
        html_body = """<!DOCTYPE html>
<html>
<body style="font-family: Arial, sans-serif; background: #0b0f19; color: #e2e8f0; padding: 24px;">
  <div style="max-width: 480px; margin: 0 auto; background: #131b2e; border: 1px solid #1e293b; border-radius: 8px; padding: 24px;">
    <h2 style="color: #22c55e; margin-top: 0;">✅ Gmail SMTP Test Successful</h2>
    <p>ForensicChain Gmail SMTP configuration <strong>successfully</strong> verified!</p>
    <p>ఇప్పటి నుంచి OTP emails మీ Gmail account ద్వారా deliver అవుతాయి.</p>
    <hr style="border-color: #1e293b;">
    <p style="font-size: 12px; color: #64748b;">ForensicChain v7.1.0 &bull; Gmail SMTP Connection Test</p>
  </div>
</body>
</html>"""

        msg.attach(MIMEText(text_body, "plain", "utf-8"))
        msg.attach(MIMEText(html_body, "html", "utf-8"))

        print(f"\n[...] Test email పంపుతున్నాం: {test_to}")
        server.sendmail(MAIL_USERNAME, [test_to], msg.as_string())
        print(f"[OK] Test email successfully sent to: {test_to}")
        print("     మీ inbox (and spam folder) check చేయి.")

    server.quit()
    print()
    print("=" * 55)
    print("  [SUCCESS] Gmail SMTP Configuration COMPLETE!")
    print("  ForensicChain OTP emails పని చేస్తున్నాయి.")
    print("=" * 55)

except smtplib.SMTPAuthenticationError:
    print()
    print("[FAILED] Authentication Error!")
    print()
    print("  Possible causes:")
    print("  1. App Password తప్పుగా enter చేశారు.")
    print("     → Google Account -> Security -> App Passwords లో regenerate చేయి.")
    print()
    print("  2. 2-Step Verification enable కాలేదు.")
    print("     → Google Account -> Security -> 2-Step Verification -> Enable")
    print()
    print("  3. Regular password వాడారు (App Password కాదు).")
    print("     → App Passwords మాత్రమే పని చేస్తాయి, regular password కాదు.")
    print()
    print("  4. App Password లో spaces ఉన్నాయి.")
    print("     → Spaces తీసివేసి 16 chars మాత్రమే పెట్టు: xxxxxxxxxxxxxxxxxxxx")
    sys.exit(1)

except smtplib.SMTPConnectError:
    print()
    print(f"[FAILED] Cannot connect to {MAIL_SERVER}:{MAIL_PORT}")
    print("  Internet connection లేదా firewall check చేయి.")
    sys.exit(1)

except Exception as exc:
    print(f"\n[FAILED] Unexpected error: {exc}")
    sys.exit(1)
