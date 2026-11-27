"""
app/routes/auth.py - Authentication, Registration, Two-Step OTP Verification & Account Lifecycle
================================================================================================
Cybersecurity Digital Forensics Investigation Platform — Version 7.1.0
Phase 7.1 — Complete Authentication Repair & Email OTP Two-Step Verification
"""
import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Optional, Tuple
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    jsonify,
    current_app,
)

from app import db
from app.models.user import (
    User,
    OTPChallenge,
    PasswordResetToken,
    ROLE_ADMINISTRATOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_AUDITOR,
    ROLE_READ_ONLY_REVIEWER,
    ALL_ROLES,
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_PENDING_VERIFICATION,
    ACCOUNT_STATUS_SUSPENDED,
    ACCOUNT_STATUS_REJECTED,
)
from app.utils.security import (
    login_user,
    logout_user,
    get_current_user,
    login_required,
    permission_required,
    validate_password_strength,
    check_login_rate_limit,
    record_login_attempt,
    clear_login_attempts,
    invalidate_user_sessions,
)
from app.utils.audit import record_audit_event
from app.utils.email_service import (
    send_otp_email,
    send_password_reset_email,
    mask_email,
    EmailDeliveryError,
)

auth_bp = Blueprint("auth", __name__)


# ---------------------------------------------------------------------------
# Internal Helper Functions
# ---------------------------------------------------------------------------

def _generate_and_send_otp(user: User, purpose: str, ip: str = "") -> Tuple[OTPChallenge, str]:
    """
    Generate a cryptographically secure 6-digit OTP code, invalidate prior
    unconsumed challenges of the same purpose for this user, persist the
    salted SHA-256 hash, and dispatch the notification email.

    Returns:
        (OTPChallenge, raw_otp_code)
    """
    # 1. Invalidate any prior unconsumed challenges for this user and purpose
    prior_challenges = OTPChallenge.query.filter_by(
        user_id=user.id,
        purpose=purpose,
        consumed_at=None,
    ).all()
    for pc in prior_challenges:
        pc.consumed_at = datetime.utcnow()

    # 2. Generate random 6-digit code
    otp_code = f"{secrets.randbelow(1000000):06d}"

    # 3. Calculate expiration
    expiry_seconds = current_app.config.get("OTP_EXPIRY_SECONDS", 300)
    expires_at = datetime.utcnow() + timedelta(seconds=expiry_seconds)

    # 4. Create and persist OTPChallenge with salted hash
    challenge = OTPChallenge(
        challenge_id=uuid.uuid4().hex,
        user_id=user.id,
        purpose=purpose,
        expires_at=expires_at,
        ip_address=ip,
        attempts=0,
        max_attempts=5,
    )
    challenge.set_otp(otp_code)
    db.session.add(challenge)
    db.session.commit()

    # 5. Dispatch email
    send_otp_email(user.email, otp_code, purpose, user.full_name)

    return challenge, otp_code


# ---------------------------------------------------------------------------
# Authentication Routes (Login, 2-Step OTP, Logout)
# ---------------------------------------------------------------------------

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """
    Investigator authentication entrypoint (Step 1).
    Validates username or email + password, enforces rate limiting, account lockout,
    active status, email verification, and administrator approval.
    Upon valid password, initiates Step 2 (Email OTP Two-Step Verification).
    """
    if request.method == "POST":
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or "127.0.0.1"

        # 1. Rate limiting check per client IP and identifier
        allowed, retry_after = check_login_rate_limit(client_ip, identifier, max_attempts=10, window_seconds=60)
        if not allowed:
            record_audit_event(
                action="LOGIN_RATE_LIMITED",
                target_resource=f"user:{identifier or 'ANONYMOUS'}",
                result="DENIED",
                metadata={"ip": client_ip, "retry_after_seconds": retry_after},
                user_id=identifier or "ANONYMOUS",
                ip_address=client_ip,
            )
            flash(f"Rate limit exceeded: Too many attempts. Please try again in {retry_after} seconds.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 429

        # 2. Resolve user by username OR email (case-insensitive email matching)
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()

        # 3. Account lockout check
        if user and user.locked_until and user.locked_until > datetime.utcnow():
            remaining = int((user.locked_until - datetime.utcnow()).total_seconds() / 60)
            record_audit_event(
                action="LOGIN_LOCKED_ACCOUNT",
                target_resource=f"user:{user.username}",
                result="FAILURE",
                metadata={"reason": "account_temporarily_locked", "remaining_minutes": remaining},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash(f"Account is temporarily locked due to excessive failed attempts. Try again in {remaining} minutes.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 403

        # 4. Credential verification (Generic error prevents account enumeration)
        if not user or not user.check_password(password):
            record_login_attempt(client_ip, identifier)
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= 5:
                    user.locked_until = datetime.utcnow() + timedelta(minutes=15)
                db.session.commit()

            record_audit_event(
                action="LOGIN_FAILED",
                target_resource=f"user:{identifier}",
                result="FAILURE",
                metadata={"identifier": identifier, "reason": "invalid_credentials"},
                user_id=user.username if user else (identifier or "ANONYMOUS"),
                ip_address=client_ip,
            )
            flash("Invalid username/email or password.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 401

        # 5. Account status checks (Suspended, Rejected, Inactive)
        user_status = getattr(user, "status", ACCOUNT_STATUS_ACTIVE)
        if user_status == ACCOUNT_STATUS_REJECTED:
            record_audit_event(
                action="LOGIN_REJECTED_ACCOUNT",
                target_resource=f"user:{user.username}",
                result="DENIED",
                metadata={"username": user.username, "reason": "account_rejected"},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Your account registration request has been rejected. Please contact support.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 403

        if not user.is_active or user_status == ACCOUNT_STATUS_SUSPENDED:
            record_audit_event(
                action="LOGIN_SUSPENDED_ACCOUNT",
                target_resource=f"user:{user.username}",
                result="DENIED",
                metadata={"username": user.username, "reason": "account_suspended"},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Your account has been suspended. Please contact your system administrator.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 403

        # 6. Email verification check
        if not user.email_verified or user_status == ACCOUNT_STATUS_PENDING_VERIFICATION:
            record_audit_event(
                action="LOGIN_UNVERIFIED_EMAIL",
                target_resource=f"user:{user.username}",
                result="DENIED",
                metadata={"username": user.username, "email": user.email},
                user_id=user.username,
                ip_address=client_ip,
            )
            try:
                challenge, _ = _generate_and_send_otp(user, purpose="email_verification", ip=client_ip)
                session["pending_reg_user_id"] = user.id
                session["pending_reg_challenge_id"] = challenge.challenge_id
                session["pending_reg_email"] = mask_email(user.email)
                session["pending_reg_expires_at"] = challenge.expires_at.timestamp()
            except Exception as e:
                flash(f"Your email address is unverified, but OTP dispatch failed: {str(e)}", "danger")
                return render_template("auth/login.html", page_title="Investigator Login"), 403

            flash(f"Your email address is not yet verified. A 6-digit verification code has been dispatched to {mask_email(user.email)}.", "warning")
            return redirect(url_for("auth.verify_email"))

        # 7. Administrator approval check (Reserved for privileged accounts requiring approval)
        # Normal Read-Only Reviewer accounts never require administrator approval after email verification.
        if user.role != ROLE_READ_ONLY_REVIEWER and user.pending_approval:
            record_audit_event(
                action="LOGIN_PENDING_APPROVAL",
                target_resource=f"user:{user.username}",
                result="DENIED",
                metadata={"username": user.username, "reason": "pending_admin_approval"},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Your account registration is pending administrator approval for privileged access. Please contact your system administrator.", "warning")
            return render_template("auth/login.html", page_title="Investigator Login"), 403

        # 8. Password validated: Initiate Step 2 (Email OTP Two-Step Verification)
        # CRITICAL: Do NOT create an authenticated session yet!
        try:
            challenge, _ = _generate_and_send_otp(user, purpose="login", ip=client_ip)
        except EmailDeliveryError as mail_err:
            record_audit_event(
                action="LOGIN_2FA_DISPATCH_FAILED",
                target_resource=f"user:{user.username}",
                result="FAILURE",
                metadata={"error": str(mail_err)},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash(f"Two-Step Verification Error: Unable to send verification email. {str(mail_err)}", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 500

        # Store short-lived pending authentication state in session
        session.clear()
        session["pending_2fa_user_id"] = user.id
        session["pending_2fa_challenge_id"] = challenge.challenge_id
        session["pending_2fa_email_masked"] = mask_email(user.email)
        session["pending_2fa_expires_at"] = challenge.expires_at.timestamp()
        session["pending_2fa_next_url"] = request.args.get("next") or ""

        record_audit_event(
            action="LOGIN_2FA_CHALLENGE_ISSUED",
            target_resource=f"user:{user.username}",
            result="SUCCESS",
            metadata={"challenge_id": challenge.challenge_id, "masked_email": mask_email(user.email)},
            user_id=user.username,
            ip_address=client_ip,
        )

        flash(f"Two-Step Verification: A 6-digit verification code has been dispatched to {mask_email(user.email)}.", "info")
        return redirect(url_for("auth.verify_login_otp"))

    return render_template("auth/login.html", page_title="Investigator Login")


@auth_bp.route("/verify-login-otp", methods=["GET", "POST"])
def verify_login_otp():
    """
    Step 2 of Login: Validate six-digit email OTP challenge.
    Only upon successful OTP validation is the authenticated session established.
    """
    pending_user_id = session.get("pending_2fa_user_id")
    challenge_id = session.get("pending_2fa_challenge_id")

    if not pending_user_id or not challenge_id:
        flash("No active two-step verification in progress. Please log in.", "warning")
        return redirect(url_for("auth.login"))

    user = User.query.get(pending_user_id)
    if not user:
        session.clear()
        flash("Session error. Please log in again.", "danger")
        return redirect(url_for("auth.login"))

    challenge = OTPChallenge.query.filter_by(
        challenge_id=challenge_id,
        user_id=user.id,
        purpose="login",
    ).first()

    if not challenge:
        session.clear()
        flash("Verification challenge not found. Please log in again.", "danger")
        return redirect(url_for("auth.login"))

    masked_email = session.get("pending_2fa_email_masked", mask_email(user.email))
    expires_at_ts = session.get("pending_2fa_expires_at", challenge.expires_at.timestamp())
    remaining_seconds = max(0, int(expires_at_ts - datetime.utcnow().timestamp()))

    if request.method == "POST":
        submitted_otp = (request.form.get("otp") or request.form.get("otp_code") or "").strip()
        client_ip = request.remote_addr or "127.0.0.1"

        # Check challenge validity
        if challenge.consumed_at is not None:
            flash("This verification code has already been used. Please log in again.", "danger")
            return render_template("auth/verify_login_otp.html", page_title="Verify Login OTP", masked_email=masked_email, remaining_seconds=0), 400

        if datetime.utcnow() > challenge.expires_at:
            record_audit_event(
                action="LOGIN_2FA_EXPIRED",
                target_resource=f"user:{user.username}",
                result="FAILURE",
                metadata={"challenge_id": challenge.challenge_id},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Verification code has expired. Please request a new code.", "danger")
            return render_template("auth/verify_login_otp.html", page_title="Verify Login OTP", masked_email=masked_email, remaining_seconds=0), 400

        if challenge.attempts >= challenge.max_attempts:
            record_audit_event(
                action="LOGIN_2FA_MAX_ATTEMPTS_EXCEEDED",
                target_resource=f"user:{user.username}",
                result="DENIED",
                metadata={"challenge_id": challenge.challenge_id},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Maximum verification attempts exceeded. Please log in again.", "danger")
            return render_template("auth/verify_login_otp.html", page_title="Verify Login OTP", masked_email=masked_email, remaining_seconds=0), 400

        # Verify OTP code
        if not challenge.verify_otp(submitted_otp):
            db.session.commit()
            remaining_attempts = max(0, challenge.max_attempts - challenge.attempts)
            record_audit_event(
                action="LOGIN_2FA_FAILED",
                target_resource=f"user:{user.username}",
                result="FAILURE",
                metadata={"attempts": challenge.attempts, "remaining": remaining_attempts},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash(f"Invalid verification code. {remaining_attempts} attempt(s) remaining.", "danger")
            return render_template(
                "auth/verify_login_otp.html",
                page_title="Verify Login OTP",
                masked_email=masked_email,
                remaining_seconds=remaining_seconds,
            ), 400

        # Verification Succeeded!
        challenge.consumed_at = datetime.utcnow()
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login = datetime.utcnow()
        clear_login_attempts(client_ip, user.username)
        db.session.commit()

        next_url = session.get("pending_2fa_next_url") or url_for("main.dashboard")

        # Establish fully authenticated session
        login_user(user)

        record_audit_event(
            action="LOGIN_SUCCESS_2FA",
            target_resource=f"user:{user.username}",
            result="SUCCESS",
            metadata={"role": user.role, "method": "email_otp"},
            user_id=user.username,
            ip_address=client_ip,
        )

        if user.must_change_password:
            flash("Zero-Trust Security Notice: Please set a new permanent password to continue.", "info")
            return redirect(url_for("auth.change_password"))

        flash(f"Authentication verified. Welcome back, {user.full_name}.", "success")
        return redirect(next_url)

    return render_template(
        "auth/verify_login_otp.html",
        page_title="Verify Login OTP",
        masked_email=masked_email,
        remaining_seconds=remaining_seconds,
    )


@auth_bp.route("/resend-login-otp", methods=["POST"])
def resend_login_otp():
    """Resend a fresh 6-digit OTP for pending two-step login authentication."""
    pending_user_id = session.get("pending_2fa_user_id")
    if not pending_user_id:
        flash("No active verification session found. Please log in.", "warning")
        return redirect(url_for("auth.login"))

    user = User.query.get(pending_user_id)
    if not user:
        flash("User not found. Please log in again.", "danger")
        return redirect(url_for("auth.login"))

    client_ip = request.remote_addr or "127.0.0.1"
    try:
        challenge, _ = _generate_and_send_otp(user, purpose="login", ip=client_ip)
        session["pending_2fa_challenge_id"] = challenge.challenge_id
        session["pending_2fa_expires_at"] = challenge.expires_at.timestamp()
        flash("A new 6-digit verification code has been dispatched to your email.", "info")
    except EmailDeliveryError as err:
        flash(f"Error dispatching OTP: {str(err)}", "danger")

    return redirect(url_for("auth.verify_login_otp"))


@auth_bp.route("/logout", methods=["POST", "GET"])
def logout():
    """
    Investigator logout endpoint.
    POST method strictly required for state change; GET redirects with warning.
    """
    user = get_current_user()
    username = user.username if user else "ANONYMOUS"

    if request.method == "POST":
        record_audit_event(
            action="LOGOUT",
            target_resource=f"user:{username}",
            result="SUCCESS",
            user_id=username,
        )
        logout_user()
        flash("You have been securely logged out.", "info")
        return redirect(url_for("auth.login"))

    # If GET requested, execute logout but log notification
    record_audit_event(
        action="LOGOUT_GET_REQUESTED",
        target_resource=f"user:{username}",
        result="SUCCESS",
        user_id=username,
    )
    logout_user()
    flash("You have been securely logged out.", "info")
    return redirect(url_for("auth.login"))


# ---------------------------------------------------------------------------
# Registration & Email Verification Routes
# ---------------------------------------------------------------------------

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """
    Public registration portal for new investigators.
    Enforces email format, password complexity, unique constraints, and
    restricts new accounts to a safe default role (Read-Only Reviewer) with
    pending administrator approval and mandatory email verification.
    """
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        client_ip = request.remote_addr or "127.0.0.1"

        # 1. Required field checks
        if not full_name or not username or not email or not password or not confirm_password:
            flash("All fields are required to register an account.", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        # 2. Email format validation
        email_regex = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
        if not re.match(email_regex, email):
            flash("Please enter a valid email address.", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        # 3. Username format validation
        if not re.match(r"^[a-zA-Z0-9_.-]{3,30}$", username):
            flash("Username must be between 3 and 30 characters and contain only letters, numbers, underscores, or hyphens.", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        # 4. Password confirmation check
        if password != confirm_password:
            flash("Passwords do not match. Please re-enter.", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        # 5. Password complexity validation (NIST 800-63B Zero-Trust Policy)
        is_strong, err_msg = validate_password_strength(password)
        if not is_strong:
            flash(f"Password Complexity Error: {err_msg}", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        # 6. Duplicate checks
        if User.query.filter_by(username=username).first():
            record_audit_event(
                action="REGISTRATION_DUPLICATE_USERNAME",
                target_resource=f"user:{username}",
                result="FAILURE",
                user_id=username,
                ip_address=client_ip,
            )
            flash("Username is already registered. Please choose a different username.", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        if User.query.filter_by(email=email).first():
            record_audit_event(
                action="REGISTRATION_DUPLICATE_EMAIL",
                target_resource=f"user:{email}",
                result="FAILURE",
                user_id=username,
                ip_address=client_ip,
            )
            flash("Email address is already registered. Please log in or request a password reset.", "danger")
            return render_template("auth/register.html", page_title="Investigator Registration"), 400

        # 7. Safe Default Role & Account Provisioning
        # MANDATORY ROLE SECURITY: Always assign Read-Only Reviewer role
        # Normal user lifecycle starts as pending_verification; becomes Active automatically upon OTP verification
        new_user = User(
            full_name=full_name,
            username=username,
            email=email,
            role=ROLE_READ_ONLY_REVIEWER,
            is_active=True,
            email_verified=False,
            pending_approval=False,
            status=ACCOUNT_STATUS_PENDING_VERIFICATION,
            must_change_password=False,
        )
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()

        # 8. Dispatch Email Verification OTP
        try:
            challenge, _ = _generate_and_send_otp(new_user, purpose="email_verification", ip=client_ip)
        except EmailDeliveryError as mail_err:
            record_audit_event(
                action="REGISTRATION_OTP_DISPATCH_FAILED",
                target_resource=f"user:{username}",
                result="FAILURE",
                metadata={"error": str(mail_err)},
                user_id=username,
                ip_address=client_ip,
            )
            flash(f"Account created, but email dispatch failed: {str(mail_err)}", "warning")
            return redirect(url_for("auth.login"))

        # Set session state for verification page
        session["pending_reg_user_id"] = new_user.id
        session["pending_reg_challenge_id"] = challenge.challenge_id
        session["pending_reg_email"] = mask_email(email)
        session["pending_reg_expires_at"] = challenge.expires_at.timestamp()

        record_audit_event(
            action="USER_REGISTERED",
            target_resource=f"user:{username}",
            result="SUCCESS",
            metadata={"assigned_role": ROLE_READ_ONLY_REVIEWER, "pending_approval": True},
            user_id=username,
            ip_address=client_ip,
        )

        flash("Registration successful! A 6-digit verification code has been dispatched to your email.", "success")
        return redirect(url_for("auth.verify_email"))

    return render_template("auth/register.html", page_title="Investigator Registration")


@auth_bp.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    """Verify email address using 6-digit registration OTP."""
    pending_reg_user_id = session.get("pending_reg_user_id")
    challenge_id = session.get("pending_reg_challenge_id")

    if not pending_reg_user_id or not challenge_id:
        flash("No pending email verification found. Please log in or register.", "warning")
        return redirect(url_for("auth.login"))

    user = User.query.get(pending_reg_user_id)
    if not user:
        session.clear()
        flash("User session not found. Please log in or register.", "danger")
        return redirect(url_for("auth.login"))

    challenge = OTPChallenge.query.filter_by(
        challenge_id=challenge_id,
        user_id=user.id,
        purpose="email_verification",
    ).first()

    if not challenge:
        flash("Verification challenge not found. Please request a new code.", "danger")
        return redirect(url_for("auth.login"))

    masked_email = session.get("pending_reg_email", mask_email(user.email))
    expires_at_ts = session.get("pending_reg_expires_at", challenge.expires_at.timestamp())
    remaining_seconds = max(0, int(expires_at_ts - datetime.utcnow().timestamp()))

    if request.method == "POST":
        submitted_otp = (request.form.get("otp") or request.form.get("otp_code") or "").strip()
        client_ip = request.remote_addr or "127.0.0.1"

        if challenge.consumed_at is not None:
            flash("This verification code has already been used.", "danger")
            return render_template("auth/verify_email.html", page_title="Verify Email Address", masked_email=masked_email, remaining_seconds=0), 400

        if datetime.utcnow() > challenge.expires_at:
            record_audit_event(
                action="EMAIL_VERIFY_EXPIRED",
                target_resource=f"user:{user.username}",
                result="FAILURE",
                metadata={"challenge_id": challenge.challenge_id},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Verification code has expired. Please request a new code.", "danger")
            return render_template("auth/verify_email.html", page_title="Verify Email Address", masked_email=masked_email, remaining_seconds=0), 400

        if challenge.attempts >= challenge.max_attempts:
            record_audit_event(
                action="EMAIL_VERIFY_MAX_ATTEMPTS",
                target_resource=f"user:{user.username}",
                result="DENIED",
                metadata={"challenge_id": challenge.challenge_id},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash("Maximum verification attempts exceeded. Please request a new code.", "danger")
            return render_template("auth/verify_email.html", page_title="Verify Email Address", masked_email=masked_email, remaining_seconds=0), 400

        if not challenge.verify_otp(submitted_otp):
            db.session.commit()
            remaining_attempts = max(0, challenge.max_attempts - challenge.attempts)
            record_audit_event(
                action="EMAIL_VERIFY_FAILED",
                target_resource=f"user:{user.username}",
                result="FAILURE",
                metadata={"attempts": challenge.attempts, "remaining": remaining_attempts},
                user_id=user.username,
                ip_address=client_ip,
            )
            flash(f"Invalid verification code. {remaining_attempts} attempt(s) remaining.", "danger")
            return render_template("auth/verify_email.html", page_title="Verify Email Address", masked_email=masked_email, remaining_seconds=remaining_seconds), 400

        # Verification Succeeded!
        challenge.consumed_at = datetime.utcnow()
        user.email_verified = True
        user.status = ACCOUNT_STATUS_ACTIVE
        user.is_active = True
        user.pending_approval = False
        db.session.commit()

        # Clear pending registration session
        session.pop("pending_reg_user_id", None)
        session.pop("pending_reg_challenge_id", None)
        session.pop("pending_reg_email", None)
        session.pop("pending_reg_expires_at", None)

        record_audit_event(
            action="EMAIL_VERIFIED",
            target_resource=f"user:{user.username}",
            result="SUCCESS",
            metadata={"email": user.email, "status": "active"},
            user_id=user.username,
            ip_address=client_ip,
        )

        flash("Email verified successfully! Your account is now active. Please log in with your credentials.", "success")
        return redirect(url_for("auth.login"))

    return render_template(
        "auth/verify_email.html",
        page_title="Verify Email Address",
        masked_email=masked_email,
        remaining_seconds=remaining_seconds,
    )


@auth_bp.route("/resend-email-otp", methods=["POST"])
def resend_email_otp():
    """Resend a fresh email verification OTP."""
    pending_reg_user_id = session.get("pending_reg_user_id")
    if not pending_reg_user_id:
        flash("No active registration found. Please log in or register.", "warning")
        return redirect(url_for("auth.login"))

    user = User.query.get(pending_reg_user_id)
    if not user:
        flash("User not found.", "danger")
        return redirect(url_for("auth.login"))

    client_ip = request.remote_addr or "127.0.0.1"
    try:
        challenge, _ = _generate_and_send_otp(user, purpose="email_verification", ip=client_ip)
        session["pending_reg_challenge_id"] = challenge.challenge_id
        session["pending_reg_expires_at"] = challenge.expires_at.timestamp()
        flash("A new 6-digit verification code has been dispatched to your email.", "info")
    except EmailDeliveryError as err:
        flash(f"Error dispatching OTP: {str(err)}", "danger")

    return redirect(url_for("auth.verify_email"))


# ---------------------------------------------------------------------------
# Password Reset Routes
# ---------------------------------------------------------------------------

@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """
    Request a secure time-limited password reset link via registered email.
    Employs generic responses to prevent account enumeration.
    """
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        client_ip = request.remote_addr or "127.0.0.1"

        user = User.query.filter_by(email=email).first()

        # Generic response regardless of whether email exists (enumeration prevention)
        generic_msg = (
            "If an investigator account is associated with that email address, "
            "password reset instructions have been dispatched."
        )

        if user and user.is_active:
            # Invalidate any prior unused reset tokens for this user
            prior_tokens = PasswordResetToken.query.filter_by(
                user_id=user.id,
                used_at=None,
            ).all()
            for pt in prior_tokens:
                pt.used_at = datetime.utcnow()

            # Create fresh secure reset token
            raw_token, token_obj = PasswordResetToken.create_for_user(user.id, expiry_minutes=15)
            db.session.add(token_obj)
            db.session.commit()

            reset_url = url_for("auth.reset_password", token=raw_token, _external=True)

            try:
                send_password_reset_email(user.email, reset_url, user.full_name)
                record_audit_event(
                    action="PASSWORD_RESET_REQUESTED",
                    target_resource=f"user:{user.username}",
                    result="SUCCESS",
                    metadata={"email": mask_email(user.email)},
                    user_id=user.username,
                    ip_address=client_ip,
                )
            except EmailDeliveryError as err:
                record_audit_event(
                    action="PASSWORD_RESET_DISPATCH_FAILED",
                    target_resource=f"user:{user.username}",
                    result="FAILURE",
                    metadata={"error": str(err)},
                    user_id=user.username,
                    ip_address=client_ip,
                )

        flash(generic_msg, "info")
        return redirect(url_for("auth.login"))

    return render_template("auth/forgot_password.html", page_title="Forgot Password")


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    """
    Update password using a validated secure reset token.
    Invalidates existing sessions upon password modification.
    """
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    reset_record = PasswordResetToken.query.filter_by(
        token_hash=token_hash,
    ).first()

    if not reset_record or not reset_record.is_valid():
        flash("Password reset link is invalid or has expired. Please request a new one.", "danger")
        return redirect(url_for("auth.forgot_password"))

    user = User.query.get(reset_record.user_id)
    if not user:
        flash("User account not found.", "danger")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")
        client_ip = request.remote_addr or "127.0.0.1"

        if new_password != confirm_password:
            flash("Passwords do not match. Please re-enter.", "danger")
            return render_template("auth/reset_password.html", page_title="Reset Password", token=token), 400

        is_strong, err_msg = validate_password_strength(new_password)
        if not is_strong:
            flash(f"Password Complexity Error: {err_msg}", "danger")
            return render_template("auth/reset_password.html", page_title="Reset Password", token=token), 400

        # Update credentials and invalidate sessions
        user.set_password(new_password)
        user.must_change_password = False
        user.password_changed_at = datetime.utcnow()
        user.failed_login_attempts = 0
        user.locked_until = None
        invalidate_user_sessions(user)

        # Mark token consumed
        reset_record.used_at = datetime.utcnow()
        db.session.commit()

        record_audit_event(
            action="PASSWORD_RESET_COMPLETED",
            target_resource=f"user:{user.username}",
            result="SUCCESS",
            metadata={"user": user.username},
            user_id=user.username,
            ip_address=client_ip,
        )

        flash("Your password has been successfully reset. Please log in with your new credentials.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/reset_password.html", page_title="Reset Password", token=token)


@auth_bp.route("/change-password", methods=["GET", "POST"])
def change_password():
    """
    Mandatory password change workflow for initial logins or user-requested resets.
    Enforces strong password policy and remotely invalidates stale sessions.
    """
    user = get_current_user()
    if not user:
        flash("Please log in first.", "warning")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Verify current password
        if not user.check_password(current_password):
            flash("Current password entered is incorrect.", "danger")
            return render_template("auth/change_password.html", page_title="Change Password")

        # Verify confirmation
        if new_password != confirm_password:
            flash("New password and confirmation do not match.", "danger")
            return render_template("auth/change_password.html", page_title="Change Password")

        # Check not reusing current password
        if current_password == new_password:
            flash("New password cannot be identical to your current password.", "danger")
            return render_template("auth/change_password.html", page_title="Change Password")

        # Validate password complexity
        is_strong, err_msg = validate_password_strength(new_password)
        if not is_strong:
            flash(f"Password Complexity Error: {err_msg}", "danger")
            return render_template("auth/change_password.html", page_title="Change Password")

        # Apply password change
        user.set_password(new_password)
        user.must_change_password = False
        user.password_changed_at = datetime.utcnow()
        invalidate_user_sessions(user)
        db.session.commit()

        # Re-login with fresh session token
        login_user(user)

        record_audit_event(
            action="PASSWORD_CHANGED",
            target_resource=f"user:{user.username}",
            result="SUCCESS",
            metadata={"user": user.username, "policy": "zero_trust_complexity_verified"},
            user_id=user.username,
        )

        flash("Your password has been securely updated.", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("auth/change_password.html", page_title="Change Password", user=user)


# ---------------------------------------------------------------------------
# Investigator Account Management (Administrator Only)
# ---------------------------------------------------------------------------

@auth_bp.route("/users")
@login_required
@permission_required("manage_users")
def list_users():
    """List all investigator accounts with status, verification, and approval states."""
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template(
        "auth/users.html",
        page_title="Investigator Account Management",
        users=users,
        roles=ALL_ROLES,
    )


@auth_bp.route("/users/create", methods=["POST"])
@login_required
@permission_required("manage_users")
def create_user():
    """Create a new investigator account directly (Administrator only)."""
    username = request.form.get("username", "").strip().lower()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    full_name = request.form.get("full_name", "").strip()
    role = request.form.get("role", ROLE_FORENSIC_EXAMINER)

    if not username or not email or not password or not full_name:
        flash("All fields are required to register an investigator.", "danger")
        return redirect(url_for("auth.list_users"))

    if User.query.filter((User.username == username) | (User.email == email)).first():
        flash("Username or email already registered.", "danger")
        return redirect(url_for("auth.list_users"))

    if role not in ALL_ROLES:
        flash("Invalid role specified.", "danger")
        return redirect(url_for("auth.list_users"))

    is_strong, err_msg = validate_password_strength(password)
    if not is_strong:
        flash(f"Password Complexity Error: {err_msg}", "danger")
        return redirect(url_for("auth.list_users"))

    admin = get_current_user()
    new_user = User(
        username=username,
        email=email,
        full_name=full_name,
        role=role,
        is_active=True,
        email_verified=True,  # Admin-created users are pre-verified
        pending_approval=False, # Admin-created users are pre-approved
        approved_by=admin.username if admin else "ADMIN",
        approved_at=datetime.utcnow(),
        must_change_password=True,
    )
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.commit()

    record_audit_event(
        action="USER_CREATED",
        target_resource=f"user:{username}",
        result="SUCCESS",
        metadata={"created_user": username, "role": role},
        user_id=admin.username if admin else "ADMIN",
    )

    flash(f"Investigator account '{username}' created successfully.", "success")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/approve", methods=["POST"])
@login_required
@permission_required("manage_users")
def approve_user(user_id: int):
    """Approve a pending user registration or privileged role (Administrator only)."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()

    target_user.pending_approval = False
    target_user.status = ACCOUNT_STATUS_ACTIVE
    target_user.is_active = True
    target_user.approved_by = admin.username
    target_user.approved_at = datetime.utcnow()
    db.session.commit()

    record_audit_event(
        action="USER_APPROVED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"approved_user": target_user.username, "approved_by": admin.username},
        user_id=admin.username,
    )

    flash(f"Investigator account '{target_user.username}' has been approved and activated.", "success")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/reject", methods=["POST"])
@login_required
@permission_required("manage_users")
def reject_user(user_id: int):
    """Reject an account request (Administrator only)."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()

    if target_user.id == admin.id:
        flash("Administrators cannot reject their own active account.", "warning")
        return redirect(url_for("auth.list_users"))

    target_user.status = ACCOUNT_STATUS_REJECTED
    target_user.is_active = False
    target_user.pending_approval = False
    invalidate_user_sessions(target_user)
    db.session.commit()

    record_audit_event(
        action="USER_REJECTED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"rejected_user": target_user.username, "rejected_by": admin.username},
        user_id=admin.username,
    )

    flash(f"Account '{target_user.username}' registration request has been rejected.", "info")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/suspend", methods=["POST"])
@login_required
@permission_required("manage_users")
def suspend_user(user_id: int):
    """Suspend an active investigator account."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()

    if target_user.id == admin.id:
        flash("Administrators cannot suspend their own active account.", "warning")
        return redirect(url_for("auth.list_users"))

    target_user.status = ACCOUNT_STATUS_SUSPENDED
    target_user.is_active = False
    invalidate_user_sessions(target_user)
    db.session.commit()

    record_audit_event(
        action="USER_SUSPENDED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"target_user": target_user.username, "suspended_by": admin.username},
        user_id=admin.username,
    )

    flash(f"Account '{target_user.username}' has been suspended.", "warning")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/activate", methods=["POST"])
@login_required
@permission_required("manage_users")
def activate_user(user_id: int):
    """Activate an eligible suspended account."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()

    target_user.status = ACCOUNT_STATUS_ACTIVE
    target_user.is_active = True
    target_user.pending_approval = False
    db.session.commit()

    record_audit_event(
        action="USER_ACTIVATED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"target_user": target_user.username, "activated_by": admin.username},
        user_id=admin.username,
    )

    flash(f"Account '{target_user.username}' has been activated.", "success")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@permission_required("manage_users")
def toggle_user(user_id: int):
    """Activate or deactivate an investigator account."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()

    if target_user.id == admin.id:
        flash("Administrators cannot deactivate their own active account.", "warning")
        return redirect(url_for("auth.list_users"))

    target_user.is_active = not target_user.is_active
    target_user.status = ACCOUNT_STATUS_ACTIVE if target_user.is_active else ACCOUNT_STATUS_SUSPENDED
    if not target_user.is_active:
        invalidate_user_sessions(target_user)
    db.session.commit()

    action_label = "ACTIVATED" if target_user.is_active else "DEACTIVATED"
    record_audit_event(
        action=f"USER_{action_label}",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"target_user": target_user.username, "is_active": target_user.is_active},
        user_id=admin.username,
    )

    flash(f"Account '{target_user.username}' {action_label.lower()} successfully.", "info")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/role", methods=["POST"])
@login_required
@permission_required("manage_users")
def update_user_role(user_id: int):
    """Change role of an investigator account."""
    target_user = User.query.get_or_404(user_id)
    new_role = request.form.get("role")
    admin = get_current_user()

    if new_role not in ALL_ROLES:
        flash("Invalid role specified.", "danger")
        return redirect(url_for("auth.list_users"))

    old_role = target_user.role
    target_user.role = new_role
    db.session.commit()

    record_audit_event(
        action="USER_ROLE_CHANGED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"target_user": target_user.username, "old_role": old_role, "new_role": new_role},
        user_id=admin.username,
    )

    flash(f"Updated role for '{target_user.username}' from {old_role} to {new_role}.", "success")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@login_required
@permission_required("manage_users")
def unlock_user(user_id: int):
    """Administrator unlock for temporarily locked accounts."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()

    target_user.locked_until = None
    target_user.failed_login_attempts = 0
    db.session.commit()

    record_audit_event(
        action="USER_UNLOCKED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"target_user": target_user.username, "unlocked_by": admin.username},
        user_id=admin.username,
    )
    flash(f"Account '{target_user.username}' unlocked successfully.", "success")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@login_required
@permission_required("manage_users")
def admin_reset_password(user_id: int):
    """Administrator-initiated secure password reset with forced renewal."""
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()
    new_temp_pwd = request.form.get("temp_password", "").strip()

    if not new_temp_pwd:
        new_temp_pwd = f"Temp{secrets.token_hex(4).upper()}!2026"

    is_strong, err = validate_password_strength(new_temp_pwd)
    if not is_strong:
        flash(f"Password does not meet zero-trust complexity requirements: {err}", "danger")
        return redirect(url_for("auth.list_users"))

    target_user.set_password(new_temp_pwd)
    target_user.must_change_password = True
    target_user.password_changed_at = datetime.utcnow()
    target_user.failed_login_attempts = 0
    target_user.locked_until = None
    invalidate_user_sessions(target_user)
    db.session.commit()

    record_audit_event(
        action="USER_PASSWORD_RESET_ADMIN",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={"target_user": target_user.username, "reset_by": admin.username, "must_change_password": True},
        user_id=admin.username,
    )
    flash(f"Password for '{target_user.username}' reset. Temporary password assigned. User must change on next login.", "info")
    return redirect(url_for("auth.list_users"))


@auth_bp.route("/users/<int:user_id>/update-email", methods=["POST"])
@login_required
@permission_required("manage_users")
def update_user_email(user_id: int):
    """
    Allow an authorized administrator to update a user's registered corporate email.
    Validates format, enforces uniqueness, preserves user ID, password hash, role,
    evidence records, and audit history.
    Requires OTP verification for the new email address before it becomes active.
    """
    target_user = User.query.get_or_404(user_id)
    admin = get_current_user()
    new_email = request.form.get("email", "").strip().lower()

    # 1. Format validation
    email_regex = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    if not new_email or not email_regex.match(new_email):
        flash("Please provide a valid, well-formed email address.", "danger")
        return redirect(url_for("auth.list_users"))

    # 2. Check identical email
    if new_email == target_user.email.lower():
        flash("The specified email address is identical to the current email address.", "info")
        return redirect(url_for("auth.list_users"))

    # 3. Enforce uniqueness
    existing_user = User.query.filter(User.email.ilike(new_email), User.id != target_user.id).first()
    if existing_user:
        flash(f"Email address '{new_email}' is already registered to user '{existing_user.username}'.", "danger")
        return redirect(url_for("auth.list_users"))

    old_email = target_user.email

    # 4. Update email address and require verification
    # Preserves account ID, password hash, role, evidence and audit history.
    target_user.email = new_email
    target_user.email_verified = False
    if target_user.status == ACCOUNT_STATUS_ACTIVE:
        target_user.status = ACCOUNT_STATUS_PENDING_VERIFICATION

    invalidate_user_sessions(target_user)

    client_ip = request.remote_addr or "127.0.0.1"
    try:
        challenge, _ = _generate_and_send_otp(target_user, purpose="email_verification", ip=client_ip)
        db.session.commit()
    except EmailDeliveryError as mail_err:
        db.session.rollback()
        flash(f"Failed to dispatch verification email to '{new_email}': {str(mail_err)}", "danger")
        return redirect(url_for("auth.list_users"))
    except Exception as exc:
        db.session.rollback()
        flash(f"Error updating email: {str(exc)}", "danger")
        return redirect(url_for("auth.list_users"))

    record_audit_event(
        action="USER_EMAIL_UPDATED",
        target_resource=f"user:{target_user.username}",
        result="SUCCESS",
        metadata={
            "target_user": target_user.username,
            "old_email": old_email,
            "new_email": new_email,
            "email_verified": False,
            "updated_by": admin.username,
        },
        user_id=admin.username,
        ip_address=client_ip,
    )

    flash(
        f"Email for '{target_user.username}' updated to '{new_email}'. "
        f"A 6-digit verification code has been dispatched. The account requires verification before login.",
        "success",
    )
    return redirect(url_for("auth.list_users"))
