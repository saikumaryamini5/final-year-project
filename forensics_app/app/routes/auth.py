"""
app/routes/auth.py - Authentication & Investigator Account Management
=====================================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
"""
from datetime import datetime, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, jsonify

from app import db
from app.models.user import (
    User,
    ROLE_ADMINISTRATOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_AUDITOR,
    ROLE_READ_ONLY_REVIEWER,
    ALL_ROLES,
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

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Investigator login endpoint with zero-trust rate limiting and account lockout."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or "127.0.0.1"

        # 1. Rate limiting check per client IP and username
        allowed, retry_after = check_login_rate_limit(client_ip, username, max_attempts=10, window_seconds=60)
        if not allowed:
            record_audit_event(
                action="LOGIN_RATE_LIMITED",
                target_resource=f"user:{username or 'ANONYMOUS'}",
                result="DENIED",
                metadata={"ip": client_ip, "retry_after_seconds": retry_after},
                user_id=username or "ANONYMOUS",
                ip_address=client_ip,
            )
            flash(f"Rate limit exceeded: Too many attempts. Please try again in {retry_after} seconds.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 429

        user = User.query.filter_by(username=username).first()

        # 2. Account lockout check
        if user and user.locked_until and user.locked_until > datetime.utcnow():
            remaining = int((user.locked_until - datetime.utcnow()).total_seconds() / 60)
            record_audit_event(
                action="LOGIN_LOCKED_ACCOUNT",
                target_resource=f"user:{username}",
                result="FAILURE",
                metadata={"reason": "account_temporarily_locked", "remaining_minutes": remaining},
                user_id=username,
                ip_address=client_ip,
            )
            flash(f"Account is temporarily locked due to excessive failed attempts. Try again in {remaining} minutes.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 403

        # 3. Credential validation
        if not user or not user.check_password(password):
            record_login_attempt(client_ip, username)
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= 5:
                    user.locked_until = datetime.utcnow() + timedelta(minutes=15)
                db.session.commit()

            record_audit_event(
                action="LOGIN_FAILED",
                target_resource=f"user:{username}",
                result="FAILURE",
                metadata={"username": username, "reason": "invalid_credentials"},
                user_id=username or "ANONYMOUS",
                ip_address=client_ip,
            )
            flash("Invalid username or password.", "danger")
            return render_template("auth/login.html", page_title="Investigator Login"), 401

        # 4. Activation check
        if not user.is_active:
            record_audit_event(
                action="LOGIN_INACTIVE_ACCOUNT",
                target_resource=f"user:{username}",
                result="DENIED",
                metadata={"username": username, "reason": "account_deactivated"},
                user_id=username,
                ip_address=client_ip,
            )
            flash("Account is deactivated. Contact an administrator.", "warning")
            return render_template("auth/login.html", page_title="Investigator Login"), 403

        # 5. Successful login
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login = datetime.utcnow()
        clear_login_attempts(client_ip, username)
        db.session.commit()

        login_user(user)

        record_audit_event(
            action="LOGIN_SUCCESS",
            target_resource=f"user:{username}",
            result="SUCCESS",
            metadata={"role": user.role},
            user_id=username,
            ip_address=client_ip,
        )

        # Check if forced password change is required
        if user.must_change_password:
            flash("Zero-Trust Security Notice: Please set a new permanent password to continue.", "info")
            return redirect(url_for("auth.change_password"))

        flash(f"Welcome, {user.full_name} ({user.role})", "success")
        next_url = request.args.get("next") or url_for("main.dashboard")
        return redirect(next_url)

    return render_template("auth/login.html", page_title="Investigator Login")


@auth_bp.route("/logout", methods=["POST", "GET"])
def logout():
    """
    Investigator logout endpoint.
    POST-only enforced for security; GET provides warning and redirect.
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


@auth_bp.route("/users")
@login_required
@permission_required("manage_users")
def list_users():
    """List all investigator accounts (Administrator only)."""
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template("auth/users.html", page_title="Investigator Account Management", users=users, roles=ALL_ROLES)


@auth_bp.route("/users/create", methods=["POST"])
@login_required
@permission_required("manage_users")
def create_user():
    """Create a new investigator account (Administrator only)."""
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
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

    new_user = User(
        username=username,
        email=email,
        full_name=full_name,
        role=role,
        is_active=True,
        must_change_password=True,
    )
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.commit()

    admin = get_current_user()
    record_audit_event(
        action="USER_CREATED",
        target_resource=f"user:{username}",
        result="SUCCESS",
        metadata={"created_user": username, "role": role},
        user_id=admin.username if admin else "ADMIN",
    )

    flash(f"Investigator account '{username}' created successfully.", "success")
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
        import secrets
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
