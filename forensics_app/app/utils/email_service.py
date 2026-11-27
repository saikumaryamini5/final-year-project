"""
app/utils/email_service.py - Email Delivery Service for Two-Step OTP Verification & Password Resets
==================================================================================================
Cybersecurity Digital Forensics Investigation Platform — Version 7.1.0
"""
import logging
import re
import smtplib
import email.utils
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional, List, Dict, Any
from flask import current_app

logger = logging.getLogger(__name__)

# In-memory test mailbox for unit testing and automated validation suites
TEST_OUTBOX: List[Dict[str, Any]] = []


class EmailDeliveryError(Exception):
    """Raised when email delivery fails due to configuration or connection errors."""
    pass


def mask_email(email_str: str) -> str:
    """
    Mask an email address for privacy and enumeration prevention.
    Example: john.doe@example.com -> j***e@example.com
    """
    if not email_str or "@" not in email_str:
        return "***"
    local_part, domain = email_str.split("@", 1)
    if len(local_part) <= 2:
        masked_local = local_part[0] + "***"
    else:
        masked_local = local_part[0] + "***" + local_part[-1]
    return f"{masked_local}@{domain}"


def get_test_outbox() -> List[Dict[str, Any]]:
    """Retrieve all sent emails from the test outbox."""
    return TEST_OUTBOX


def get_last_email() -> Optional[Dict[str, Any]]:
    """Retrieve the most recently sent email from the test outbox."""
    return TEST_OUTBOX[-1] if TEST_OUTBOX else None


def clear_test_outbox() -> None:
    """Clear all messages from the in-memory test outbox."""
    TEST_OUTBOX.clear()


def send_email(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: Optional[str] = None
) -> bool:
    """
    Sends an email using the configured backend:
    - testing / in-memory: stages message in TEST_OUTBOX
    - console: prints message to stdout (dev/offline fallback)
    - smtp: dispatches via authenticated SMTP (Gmail, etc.)

    CRITICAL RECIPIENT RULE:
    to_email is ALWAYS the recipient address (the specific user receiving the OTP).
    MAIL_USERNAME is the authenticated sender address, NEVER the default recipient.

    Raises:
        EmailDeliveryError: If SMTP configuration is missing or transmission fails.
    """
    app = current_app._get_current_object()
    backend = app.config.get("MAIL_BACKEND", "smtp").lower()
    is_testing = app.config.get("TESTING", False) or backend == "testing"

    # Clean recipient address
    recipient_addr = email.utils.parseaddr(to_email.strip())[1] or to_email.strip()
    if not recipient_addr or "@" not in recipient_addr:
        raise EmailDeliveryError(f"Invalid recipient email address: '{to_email}'")

    # 1. In testing mode: stage message in memory without sending network packets
    if is_testing:
        otp_match = re.search(r"\b\d{6}\b", text_body)
        msg_record = {
            "to": recipient_addr,
            "subject": subject,
            "text_body": text_body,
            "html_body": html_body,
            "otp_code": otp_match.group(0) if otp_match else None,
        }
        TEST_OUTBOX.append(msg_record)
        return True

    # 2. In console mode: output for local development without external SMTP
    if backend == "console":
        print(f"\n{'=' * 65}\n[FORENSICCHAIN CONSOLE EMAIL]\nTo      : {recipient_addr}\nSubject : {subject}\n{text_body}\n{'=' * 65}\n")
        return True

    # 3. SMTP Mode (Production / Gmail delivery)
    mail_server = app.config.get("MAIL_SERVER", "").strip()
    mail_port = int(app.config.get("MAIL_PORT", 587))
    use_tls = app.config.get("MAIL_USE_TLS", True)
    mail_username = app.config.get("MAIL_USERNAME", "").strip()
    mail_password = app.config.get("MAIL_PASSWORD", "").strip()
    default_sender = app.config.get("MAIL_DEFAULT_SENDER", "").strip()

    if not mail_server:
        raise EmailDeliveryError(
            "SMTP server is not configured. Please set MAIL_SERVER, MAIL_PORT, "
            "MAIL_USERNAME, and MAIL_PASSWORD in your environment variables (.env)."
        )

    # Determine pure sender address for envelope
    clean_sender = email.utils.parseaddr(mail_username)[1] or mail_username
    if not clean_sender:
        clean_sender = email.utils.parseaddr(default_sender)[1] or "no-reply@forensics.local"

    # Build MIME message headers
    display_from = f"ForensicChain Security <{clean_sender}>"
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = display_from
    msg["To"] = recipient_addr

    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    if html_body:
        msg.attach(MIMEText(html_body, "html", "utf-8"))

    # Clean App Password (strip any whitespace)
    clean_password = mail_password.replace(" ", "").strip()

    try:
        if mail_port == 465:
            server = smtplib.SMTP_SSL(mail_server, mail_port, timeout=15)
        else:
            server = smtplib.SMTP(mail_server, mail_port, timeout=15)
            if use_tls:
                server.ehlo()
                server.starttls()
                server.ehlo()

        if clean_sender and clean_password:
            server.login(clean_sender, clean_password)

        # Sendmail arguments: envelope_sender, [recipient_addr], message_string
        server.sendmail(clean_sender, [recipient_addr], msg.as_string())
        server.quit()
        return True
    except smtplib.SMTPAuthenticationError as auth_err:
        raise EmailDeliveryError(
            f"SMTP Authentication Failed: Invalid credentials for '{clean_sender}'. "
            "If using Gmail, please ensure a 16-character Google App Password is used."
        ) from auth_err
    except smtplib.SMTPConnectError as conn_err:
        raise EmailDeliveryError(
            f"SMTP Connection Failed: Unable to establish connection to {mail_server}:{mail_port}. "
            "Check network connectivity and firewall settings."
        ) from conn_err
    except Exception as exc:
        raise EmailDeliveryError(f"Email Delivery Failed for {mask_email(recipient_addr)}: {str(exc)}") from exc


def send_otp_email(to_email: str, otp_code: str, purpose: str, user_name: str = "") -> bool:
    """
    Format and dispatch a 6-digit One-Time Password (OTP) notification email.
    """
    purpose_labels = {
        "login": "Login Two-Step Verification",
        "email_verification": "Email Address Verification",
        "registration": "Registration Email Verification",
        "password_reset": "Password Reset Verification",
    }
    purpose_label = purpose_labels.get(purpose, "Authentication Verification")

    greeting = f"Hello {user_name}," if user_name else "Hello,"
    expiry_min = int(current_app.config.get("OTP_EXPIRY_SECONDS", 300) / 60)

    subject = f"[ForensicChain] {purpose_label} Code: {otp_code}"

    text_body = (
        f"{greeting}\n\n"
        f"Your single-use six-digit verification code is:\n\n"
        f"    {otp_code}\n\n"
        f"Purpose: {purpose_label}\n"
        f"Validity: This code will expire in {expiry_min} minutes.\n"
        f"Attempts allowed: 5 maximum.\n\n"
        f"Security Notice: Never share this verification code with anyone. "
        f"ForensicChain security personnel will never request your code.\n\n"
        f"If you did not initiate this request, your account credentials may have been compromised. "
        f"Please notify your Lead Forensic Administrator immediately.\n\n"
        f"— ForensicChain Corporate Security Incident Response Unit\n"
    )

    html_body = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #e2e8f0; margin: 0; padding: 24px; }}
    .container {{ max-width: 540px; margin: 0 auto; background: #131b2e; border: 1px solid #1e293b; border-radius: 8px; padding: 28px; }}
    .header {{ text-align: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }}
    .title {{ font-size: 20px; font-weight: 700; color: #f59e0b; margin: 0; }}
    .badge {{ font-size: 11px; text-transform: uppercase; color: #94a3b8; letter-spacing: 0.05em; }}
    .otp-box {{ background: #0f172a; border: 2px dashed #f59e0b; border-radius: 6px; padding: 18px; text-align: center; margin: 24px 0; }}
    .otp-code {{ font-family: 'Consolas', 'Menlo', monospace; font-size: 32px; font-weight: 800; color: #fbbf24; letter-spacing: 8px; margin: 0; }}
    .meta {{ font-size: 13px; color: #94a3b8; line-height: 1.6; margin: 16px 0; }}
    .alert {{ background: #451a03; border-left: 4px solid #f59e0b; padding: 12px; font-size: 12px; color: #fed7aa; margin-top: 24px; }}
    .footer {{ font-size: 11px; color: #64748b; text-align: center; margin-top: 28px; border-top: 1px solid #1e293b; padding-top: 16px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="badge">ForensicChain Security &bull; Zero-Trust Access Portal</div>
      <h2 class="title">{purpose_label}</h2>
    </div>
    <p>{greeting}</p>
    <p>Please enter the following single-use six-digit One-Time Password (OTP) to complete your verification:</p>
    <div class="otp-box">
      <div class="otp-code">{otp_code}</div>
    </div>
    <div class="meta">
      <strong>Action:</strong> {purpose_label}<br>
      <strong>Expiration:</strong> Valid for {expiry_min} minutes (Single-use only)<br>
      <strong>Max Verification Attempts:</strong> 5 attempts allowed before invalidation
    </div>
    <div class="alert">
      <strong>Security Warning:</strong> Never disclose this verification code to anyone. If you did not request this verification, your password may be compromised. Alert your security administrator immediately.
    </div>
    <div class="footer">
      ForensicChain v7.1.0 &bull; Corporate Insider-Threat Investigation Platform
    </div>
  </div>
</body>
</html>"""

    return send_email(to_email, subject, text_body, html_body)


def send_password_reset_email(to_email: str, reset_url: str, user_name: str = "") -> bool:
    """
    Format and dispatch a secure password reset link email.
    """
    greeting = f"Hello {user_name}," if user_name else "Hello,"
    subject = "[ForensicChain] Password Reset Instructions"

    text_body = (
        f"{greeting}\n\n"
        f"A password reset request was initiated for your ForensicChain investigator account.\n\n"
        f"To reset your password, visit the following secure link (valid for 15 minutes):\n\n"
        f"    {reset_url}\n\n"
        f"Security Notice: If you did not initiate this password reset request, please disregard this email. "
        f"Your current password remains secure and will not change unless this link is verified.\n\n"
        f"— ForensicChain Corporate Security Incident Response Unit\n"
    )

    html_body = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0b0f19; color: #e2e8f0; margin: 0; padding: 24px; }}
    .container {{ max-width: 540px; margin: 0 auto; background: #131b2e; border: 1px solid #1e293b; border-radius: 8px; padding: 28px; }}
    .header {{ text-align: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }}
    .title {{ font-size: 20px; font-weight: 700; color: #38bdf8; margin: 0; }}
    .btn {{ display: inline-block; background: #0284c7; color: #ffffff !important; padding: 12px 24px; border-radius: 6px; text-decoration: none; font-weight: 600; font-size: 14px; margin: 20px 0; }}
    .btn:hover {{ background: #0369a1; }}
    .meta {{ font-size: 13px; color: #94a3b8; line-height: 1.6; margin: 16px 0; word-break: break-all; }}
    .alert {{ background: #1e293b; border-left: 4px solid #38bdf8; padding: 12px; font-size: 12px; color: #cbd5e1; margin-top: 24px; }}
    .footer {{ font-size: 11px; color: #64748b; text-align: center; margin-top: 28px; border-top: 1px solid #1e293b; padding-top: 16px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div style="font-size: 11px; text-transform: uppercase; color: #94a3b8;">ForensicChain Account Recovery</div>
      <h2 class="title">Password Reset Request</h2>
    </div>
    <p>{greeting}</p>
    <p>A password reset request was initiated for your investigator account. Click the button below to update your password:</p>
    <div style="text-align: center;">
      <a href="{reset_url}" class="btn">Reset My Password</a>
    </div>
    <div class="meta">
      Or copy and paste this link into your browser:<br>
      <a href="{reset_url}" style="color: #38bdf8;">{reset_url}</a>
    </div>
    <div class="alert">
      <strong>Notice:</strong> This link is single-use and will expire in 15 minutes. If you did not request a password reset, no action is needed.
    </div>
    <div class="footer">
      ForensicChain v7.1.0 &bull; Corporate Insider-Threat Investigation Platform
    </div>
  </div>
</body>
</html>"""

    return send_email(to_email, subject, text_body, html_body)
