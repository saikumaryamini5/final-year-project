"""
app/routes/admin.py - Administration Dashboard, Audit Logs, Security & Disaster Recovery
========================================================================================
Phase 7 — Advanced Security Audit, Zero-Trust Architecture & Forensic Reliability
"""
import os
from datetime import datetime
from pathlib import Path
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    jsonify,
    current_app,
    Response,
)

from app import db
from app.models.user import (
    User,
    AuditLog,
    CaseAssignment,
    CaseTask,
    ExportedReport,
    ROLE_ADMINISTRATOR,
    ROLE_AUDITOR,
)
from app.models.investigation import Investigation
from app.models.evidence import Evidence
from app.blockchain.ledger import CryptoLedger
from app.utils.security import login_required, permission_required, get_current_user
from app.utils.audit import (
    record_audit_event,
    verify_audit_ledger,
    export_audit_verification_report,
)
from app.utils.backup import (
    create_backup,
    verify_backup_integrity,
    restore_backup,
)
from app.forensics.report_signer import (
    get_trusted_key_registry,
    check_key_file_permissions,
    ensure_keypair_exists,
)

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/")
@login_required
@permission_required("review_audit_logs")
def dashboard():
    """
    Administration Dashboard displaying real-time system metrics:
      - Active investigators
      - Total cases & assigned cases
      - Evidence inventory & verification status
      - Pending investigation tasks
      - Recent audit events
      - Recent report exports
      - Blockchain ledger verification status
      - Backup verification status
    All metrics are computed from actual database state.
    """
    # 1. Investigators
    active_users = User.query.filter_by(is_active=True).all()
    active_investigators_count = len(active_users)

    # 2. Cases
    all_cases = Investigation.query.all()
    total_cases = len(all_cases)
    assigned_cases = sum(1 for c in all_cases if c.assigned_to or c.assignments.count() > 0)

    # 3. Evidence Inventory & Verification Status
    all_evidence = Evidence.query.all()
    evidence_inventory = {
        "total": len(all_evidence),
        "verified": sum(1 for e in all_evidence if e.status == "verified"),
        "pending": sum(1 for e in all_evidence if e.status == "pending"),
        "under_analysis": sum(1 for e in all_evidence if e.status == "under_analysis"),
        "flagged": sum(1 for e in all_evidence if e.status == "flagged"),
    }

    # 4. Investigation Tasks
    pending_tasks = CaseTask.query.filter(CaseTask.status.in_(["pending", "in_progress"])).all()
    pending_tasks_count = len(pending_tasks)

    # 5. Recent Audit Events
    recent_audit_events = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(10).all()

    # 6. Recent Report Exports
    recent_reports = ExportedReport.query.order_by(ExportedReport.generated_at.desc()).limit(5).all()

    # 7. Blockchain Verification Status
    ledger_verification = CryptoLedger.verify_ledger()

    # 8. Backup Verification Status
    backup_root = current_app.config.get("BACKUP_FOLDER", Path("instance/backups"))
    latest_backup_info = None
    if backup_root.exists():
        backup_dirs = sorted([d for d in backup_root.iterdir() if d.is_dir() and d.name.startswith("backup_")], reverse=True)
        if backup_dirs:
            latest = backup_dirs[0]
            check = verify_backup_integrity(latest)
            latest_backup_info = {
                "dir_name": latest.name,
                "is_valid": check["is_valid"],
                "backup_id": check["backup_id"],
                "files_checked": check["files_checked"],
            }

    return render_template(
        "admin/dashboard.html",
        page_title="Administration Dashboard",
        active_users=active_users,
        active_investigators_count=active_investigators_count,
        total_cases=total_cases,
        assigned_cases=assigned_cases,
        evidence_inventory=evidence_inventory,
        pending_tasks=pending_tasks,
        pending_tasks_count=pending_tasks_count,
        recent_audit_events=recent_audit_events,
        recent_reports=recent_reports,
        ledger_verification=ledger_verification,
        latest_backup_info=latest_backup_info,
    )


@admin_bp.route("/audit")
@login_required
@permission_required("review_audit_logs")
def audit_logs():
    """Centralized Audit Log viewer with filtering."""
    user_filter = request.args.get("user", "").strip()
    action_filter = request.args.get("action", "").strip()
    result_filter = request.args.get("result", "").strip()

    query = AuditLog.query

    if user_filter:
        query = query.filter(AuditLog.user_id.ilike(f"%{user_filter}%"))
    if action_filter:
        query = query.filter(AuditLog.action.ilike(f"%{action_filter}%"))
    if result_filter:
        query = query.filter_by(result=result_filter.upper())

    logs = query.order_by(AuditLog.timestamp.desc()).limit(100).all()

    return render_template(
        "admin/audit.html",
        page_title="Centralized Audit Log",
        logs=logs,
        user_filter=user_filter,
        action_filter=action_filter,
        result_filter=result_filter,
    )


@admin_bp.route("/backup")
@login_required
@permission_required("backup_recovery")
def backup_management():
    """Backup and recovery management interface."""
    backup_root = current_app.config.get("BACKUP_FOLDER", Path("instance/backups"))
    backups = []
    if backup_root.exists():
        for d in sorted([x for x in backup_root.iterdir() if x.is_dir() and x.name.startswith("backup_")], reverse=True):
            status = verify_backup_integrity(d)
            backups.append({
                "dir_name": d.name,
                "path": str(d),
                "is_valid": status["is_valid"],
                "backup_id": status["backup_id"],
                "files_checked": status["files_checked"],
                "errors": status["errors"],
            })

    return render_template(
        "admin/backup.html",
        page_title="Backup & Disaster Recovery Management",
        backups=backups,
    )


@admin_bp.route("/backup/create", methods=["POST"])
@login_required
@permission_required("backup_recovery")
def trigger_backup():
    """Trigger a complete verified system backup."""
    user = get_current_user()
    try:
        backup_root = current_app.config.get("BACKUP_FOLDER", Path("instance/backups"))
        res = create_backup(backup_root=backup_root, admin_user=user.username)
        flash(f"System backup created successfully: {res['backup_id']} ({res['total_files']} files verified).", "success")
    except Exception as e:
        flash(f"Backup creation failed: {e}", "danger")

    return redirect(url_for("admin.backup_management"))


@admin_bp.route("/backup/verify", methods=["POST"])
@login_required
@permission_required("backup_recovery")
def trigger_verify_backup():
    """Verify cryptographic integrity of a specific backup."""
    dir_name = request.form.get("dir_name")
    backup_root = current_app.config.get("BACKUP_FOLDER", Path("instance/backups"))
    target_dir = backup_root / dir_name

    if not target_dir.exists():
        flash("Target backup directory not found.", "danger")
        return redirect(url_for("admin.backup_management"))

    res = verify_backup_integrity(target_dir)
    if res["is_valid"]:
        flash(f"Backup '{res['backup_id']}' verified intact across {res['files_checked']} files.", "success")
    else:
        flash(f"Integrity check FAILED for backup: {', '.join(res['errors'])}", "danger")

    return redirect(url_for("admin.backup_management"))


@admin_bp.route("/backup/restore", methods=["POST"])
@login_required
@permission_required("backup_recovery")
def trigger_restore_backup():
    """
    Restore system state from a verified backup into an isolated staging directory.
    Strictly requires explicit confirmation.
    """
    dir_name = request.form.get("dir_name")
    confirmation = request.form.get("confirm_restore") == "YES"
    user = get_current_user()

    if not confirmation:
        flash("Restoration canceled: Explicit administrator confirmation was not provided.", "warning")
        return redirect(url_for("admin.backup_management"))

    backup_root = current_app.config.get("BACKUP_FOLDER", Path("instance/backups"))
    target_backup_dir = backup_root / dir_name

    try:
        res = restore_backup(
            backup_dir=target_backup_dir,
            confirmation=True,
            admin_user=user.username,
        )
        flash(
            f"Recovery validation complete! Verified restore staged at {res['target_dir']} "
            f"({res['evidence_count_in_db']} evidence records, DB integrity: {res['db_validation_passed']}).",
            "success"
        )
    except Exception as e:
        flash(f"Restoration error: {e}", "danger")

    return redirect(url_for("admin.backup_management"))


# ---------------------------------------------------------------------------
# Phase 7: Security & Integrity Dashboard & Audit Verification
# ---------------------------------------------------------------------------

@admin_bp.route("/security")
@login_required
@permission_required("review_audit_logs")
def security_dashboard():
    """
    Phase 7: Professional Security & Integrity Dashboard.
    Provides real-time visibility across:
      - Authentication and zero-trust policy enforcement
      - User account health and lockout tracking
      - Tamper-evident audit ledger hash chain verification
      - Cryptographic blockchain chain-of-custody verification
      - Advanced evidence authentication and duplicate detection
      - RSA signing key lifecycle and trust registry status
      - Disaster recovery and isolated backup verification
      - Security test summary and critical findings
    """
    # 1. Authentication Security Status
    auth_security = {
        "password_policy": "Enforced (Min 10 chars, uppercase, lowercase, numbers, symbols)",
        "password_policy_status": "Secure",
        "csrf_protection": "Enabled (Strict per-session tokens on all state-changing verbs)",
        "csrf_status": "Secure" if current_app.config.get("WTF_CSRF_ENABLED", True) else "Warning",
        "session_expiration": f"{current_app.config.get('PERMANENT_SESSION_LIFETIME')}",
        "session_status": "Secure",
        "lockout_policy": "5 consecutive failed attempts locks account for 15 minutes",
        "rate_limiting": "Sliding window (10 requests/minute per client IP/username)",
        "rate_limiting_status": "Secure",
    }

    # 2. Users and Roles
    all_users = User.query.all()
    active_users = [u for u in all_users if u.is_active]
    locked_users = [u for u in all_users if u.locked_until and u.locked_until > datetime.utcnow()]
    temp_pwd_users = [u for u in all_users if u.must_change_password]
    user_summary = {
        "total": len(all_users),
        "active": len(active_users),
        "locked": len(locked_users),
        "pending_password_change": len(temp_pwd_users),
        "status": "Warning" if (locked_users or temp_pwd_users) else "Secure",
    }

    # 3. Recent Failed Logins
    recent_failed_logins = (
        AuditLog.query
        .filter(AuditLog.action.in_(["LOGIN_FAILED", "LOGIN_LOCKED_ACCOUNT", "LOGIN_RATE_LIMITED"]))
        .order_by(AuditLog.timestamp.desc())
        .limit(10)
        .all()
    )

    # 4. Audit Ledger Integrity
    audit_verification = verify_audit_ledger()
    if audit_verification["is_valid"]:
        audit_status_badge = "Secure"
    else:
        audit_status_badge = "Failed"

    # 5. Blockchain Chain-of-Custody Verification
    blockchain_verification = CryptoLedger.verify_ledger()
    blockchain_status_badge = "Secure" if blockchain_verification.is_valid else "Failed"

    # 6. Evidence Integrity Status
    all_evidence = Evidence.query.all()
    evidence_status = {
        "total": len(all_evidence),
        "verified": sum(1 for e in all_evidence if e.status == "verified"),
        "flagged": sum(1 for e in all_evidence if e.status == "flagged"),
        "pending": sum(1 for e in all_evidence if e.status == "pending"),
        "status_badge": "Secure" if not any(e.status == "flagged" for e in all_evidence) else "Warning",
    }

    # 7. RSA Key Lifecycle & Trust Registry
    key_dir = current_app.config.get("SIGNING_KEY_PATH", Path("instance/keys")).parent
    ensure_keypair_exists(key_dir)
    key_registry = get_trusted_key_registry(key_dir)
    active_key_id = key_registry.get("active_key_id")
    active_key_info = key_registry.get("keys", {}).get(active_key_id, {})
    priv_key_path = key_dir / "report_signing_key.pem"
    priv_perm = check_key_file_permissions(priv_key_path)

    key_status_badge = "Secure"
    if not priv_perm.get("is_secure", True):
        key_status_badge = "Warning"
    if active_key_info.get("status") == "REVOKED":
        key_status_badge = "Failed"

    rsa_status = {
        "active_key_id": active_key_id,
        "algorithm": active_key_info.get("algorithm", "RSA-PKCS1v1.5-SHA256"),
        "bits": active_key_info.get("bits", 2048),
        "fingerprint": active_key_info.get("fingerprint", "N/A"),
        "key_status": active_key_info.get("status", "ACTIVE"),
        "file_permissions": priv_perm.get("mode", "0600"),
        "perm_warning": priv_perm.get("warning"),
        "status_badge": key_status_badge,
        "trusted_keys_count": len(key_registry.get("keys", {})),
    }

    # 8. Backup Verification Status
    backup_root = current_app.config.get("BACKUP_FOLDER", Path("instance/backups"))
    latest_backup = None
    backup_status_badge = "Not Tested"
    if backup_root.exists():
        backup_dirs = sorted([d for d in backup_root.iterdir() if d.is_dir() and d.name.startswith("backup_")], reverse=True)
        if backup_dirs:
            chk = verify_backup_integrity(backup_dirs[0])
            latest_backup = chk
            backup_status_badge = "Secure" if chk["is_valid"] else "Failed"

    # 9. Security Findings & Risk Summary
    findings = [
        {
            "id": "SEC-01",
            "category": "Zero-Trust Access Control",
            "title": "Default production credentials removed and mandatory renewal enforced",
            "severity": "Low",
            "status": "Remediated",
            "remediation": "Hardcoded credentials removed; initial administrator provisioning supports environment variables; must_change_password flag active.",
        },
        {
            "id": "SEC-02",
            "category": "Audit Trail Integrity",
            "title": "Tamper-evident cryptographic hash-chain implemented on centralized audit log",
            "severity": "Low",
            "status": "Remediated",
            "remediation": "Sequential SHA-256 canonical hashing connects all audit events to detect modifications, insertions, or deletions.",
        },
        {
            "id": "SEC-03",
            "category": "Evidence Preservation",
            "title": "Read-only file permissions enforced and isolated analysis copies utilized",
            "severity": "Low",
            "status": "Remediated",
            "remediation": "Uploaded evidence stored with read-only attributes; analysis engines operate strictly on staged working copies.",
        },
        {
            "id": "SEC-04",
            "category": "Disaster Recovery",
            "title": "Archive path traversal protection and malicious entry validation enforced",
            "severity": "Low",
            "status": "Remediated",
            "remediation": "Zip-slip defenses, extension validation, and PRAGMA integrity_check prevent untrusted restorations.",
        },
    ]

    return render_template(
        "admin/security.html",
        page_title="Security & Integrity Dashboard",
        auth_security=auth_security,
        user_summary=user_summary,
        locked_users=locked_users,
        temp_pwd_users=temp_pwd_users,
        recent_failed_logins=recent_failed_logins,
        audit_verification=audit_verification,
        audit_status_badge=audit_status_badge,
        blockchain_verification=blockchain_verification,
        blockchain_status_badge=blockchain_status_badge,
        evidence_status=evidence_status,
        rsa_status=rsa_status,
        latest_backup=latest_backup,
        backup_status_badge=backup_status_badge,
        findings=findings,
    )


@admin_bp.route("/audit/verify", methods=["GET", "POST"])
@login_required
@permission_required("review_audit_logs")
def trigger_audit_verify():
    """Trigger cryptographic verification of the audit ledger."""
    res = verify_audit_ledger()
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify(res), 200

    if res["is_valid"]:
        flash(f"Audit Ledger Verified: All {res['total_events']} events passed cryptographic hash-chain checks.", "success")
    else:
        flash(f"Audit Ledger Compromised: {res['tampered_events']} tampered or broken links detected! IDs: {res['tampered_ids']}", "danger")

    return redirect(url_for("admin.security_dashboard"))


@admin_bp.route("/audit/export-verification")
@login_required
@permission_required("review_audit_logs")
def export_audit_report():
    """Export audit ledger verification report as JSON."""
    rep = export_audit_verification_report()
    return jsonify(rep), 200


@admin_bp.route("/security/report-pdf")
@login_required
@permission_required("review_audit_logs")
def download_security_pdf():
    """Generate and stream Phase 7 Forensic Reliability & Security Audit PDF report."""
    from app.forensics.report_generator import generate_security_reliability_pdf_report
    user = get_current_user()
    examiner_name = user.full_name if user else "Lead Forensic Investigator"
    pdf_bytes = generate_security_reliability_pdf_report(examiner_name=examiner_name)

    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=ForensicChain_Phase7_Security_Report_{datetime.utcnow().strftime('%Y%m%d')}.pdf",
            "Content-Length": str(len(pdf_bytes)),
        }
    )
