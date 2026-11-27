"""
app/routes/main.py - Main / Dashboard Routes & System Health Check
==================================================================
ForensicChain — Digital Forensics & Chain-of-Custody Investigation Platform
"""
from datetime import datetime
from flask import Blueprint, render_template, jsonify, current_app, redirect, url_for, request

from app import db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation
from app.models.user import AuditLog, ROLE_ADMINISTRATOR, ROLE_AUDITOR
from app.blockchain.ledger import CryptoLedger
from app.utils.security import (
    login_required,
    get_current_user,
    filter_cases_by_user,
    filter_evidence_by_user,
    get_user_accessible_case_ids,
)

main_bp = Blueprint("main", __name__)


@main_bp.route("/login")
def root_login():
    return redirect(url_for("auth.login", **request.args))


@main_bp.route("/register")
def root_register():
    return redirect(url_for("auth.register", **request.args))


@main_bp.route("/logout", methods=["GET", "POST"])
def root_logout():
    return redirect(url_for("auth.logout", **request.args))


@main_bp.route("/")
@main_bp.route("/dashboard")
@login_required
def dashboard():
    """
    Overview dashboard — aggregates key statistics across the platform.
    Strictly isolated per-user: Newly registered users only see their own cases,
    evidence, and activity, with a clean zero-state call to action.
    """
    user = get_current_user()

    # User-filtered queries
    ev_query = filter_evidence_by_user(Evidence.query, user)
    case_query = filter_cases_by_user(Investigation.query, user)

    total_evidence = ev_query.count()
    verified_evidence = filter_evidence_by_user(Evidence.query.filter_by(status="verified"), user).count()
    pending_evidence = filter_evidence_by_user(Evidence.query.filter_by(status="pending"), user).count()
    under_analysis = filter_evidence_by_user(Evidence.query.filter_by(status="under_analysis"), user).count()

    total_investigations = case_query.count()
    active_investigations = filter_cases_by_user(Investigation.query.filter_by(status="active"), user).count()
    pending_investigations = filter_cases_by_user(Investigation.query.filter_by(status="pending"), user).count()
    critical_cases = filter_cases_by_user(Investigation.query.filter_by(severity="critical"), user).count()

    # Custody events scoped to accessible cases & evidence
    accessible_case_ids = get_user_accessible_case_ids(user)
    accessible_ev_ids = [e.evidence_id for e in ev_query.with_entities(Evidence.evidence_id).all()]

    if user and user.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR):
        custody_q = CustodyEvent.query
        audit_q = AuditLog.query
    else:
        from sqlalchemy import or_
        custody_conds = []
        if accessible_ev_ids:
            custody_conds.append(CustodyEvent.evidence_id.in_(accessible_ev_ids))
        if accessible_case_ids:
            custody_conds.append(CustodyEvent.evidence_id.in_(accessible_case_ids))
        if user:
            custody_conds.append(CustodyEvent.performed_by == user.username)
            custody_conds.append(CustodyEvent.performed_by == user.full_name)
        custody_q = CustodyEvent.query.filter(or_(*custody_conds)) if custody_conds else CustodyEvent.query.filter(CustodyEvent.id == -1)

        if user:
            audit_q = AuditLog.query.filter((AuditLog.user_id == user.username) | (AuditLog.user_id == str(user.id)))
        else:
            audit_q = AuditLog.query.filter(AuditLog.id == -1)

    total_custody_events = custody_q.count()

    # Blockchain ledger health
    try:
        ledger_stats = CryptoLedger.get_chain_stats()
    except Exception:
        ledger_stats = {"total_blocks": 0, "is_valid": True}

    # Recent activity
    recent_evidence = (
        ev_query
        .order_by(Evidence.upload_timestamp.desc())
        .limit(5)
        .all()
    )

    recent_custody = (
        custody_q
        .order_by(CustodyEvent.event_timestamp.desc())
        .limit(8)
        .all()
    )

    active_cases = (
        case_query
        .filter_by(status="active")
        .order_by(Investigation.created_at.desc())
        .all()
    )

    # Recent Audit Log events
    recent_audits = (
        audit_q
        .order_by(AuditLog.timestamp.desc())
        .limit(5)
        .all()
    )

    stats = {
        "total_evidence": total_evidence,
        "verified_evidence": verified_evidence,
        "pending_evidence": pending_evidence,
        "under_analysis": under_analysis,
        "total_investigations": total_investigations,
        "active_investigations": active_investigations,
        "pending_investigations": pending_investigations,
        "critical_cases": critical_cases,
        "total_custody_events": total_custody_events,
        "total_blocks": ledger_stats.get("total_blocks", 0),
        "ledger_valid": ledger_stats.get("is_valid", True),
    }

    return render_template(
        "dashboard.html",
        page_title="Overview Dashboard",
        stats=stats,
        recent_evidence=recent_evidence,
        recent_custody=recent_custody,
        active_cases=active_cases,
        recent_audits=recent_audits,
        ledger_stats=ledger_stats,
    )


@main_bp.route("/help")
def help_guide():
    """In-application Help & User Guide documentation portal."""
    return render_template(
        "help.html",
        page_title="ForensicChain Help & User Guide",
    )


@main_bp.route("/timeline")
@login_required
def timeline():
    """Investigation activity timeline — custody events filtered by user access."""
    user = get_current_user()
    if user and user.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR):
        events = CustodyEvent.query.order_by(CustodyEvent.event_timestamp.desc()).all()
    else:
        accessible_case_ids = get_user_accessible_case_ids(user)
        ev_query = filter_evidence_by_user(Evidence.query, user)
        accessible_ev_ids = [e.evidence_id for e in ev_query.with_entities(Evidence.evidence_id).all()]
        from sqlalchemy import or_
        conds = []
        if accessible_ev_ids:
            conds.append(CustodyEvent.evidence_id.in_(accessible_ev_ids))
        if accessible_case_ids:
            conds.append(CustodyEvent.evidence_id.in_(accessible_case_ids))
        if user:
            conds.append(CustodyEvent.performed_by == user.username)
            conds.append(CustodyEvent.performed_by == user.full_name)
        if conds:
            events = CustodyEvent.query.filter(or_(*conds)).order_by(CustodyEvent.event_timestamp.desc()).all()
        else:
            events = []
    return render_template(
        "timeline.html",
        page_title="Investigation Timeline",
        events=events,
    )


@main_bp.route("/health")
def health_check():
    """
    Deployment Readiness: Health-check endpoint for container orchestrators,
    load balancers, and monitoring systems.
    Returns JSON status without exposing sensitive configuration.
    """
    db_ok = True
    error_msg = None
    ledger_blocks = 0
    try:
        # Check SQLite connectivity
        db.session.execute(db.text("SELECT 1"))
        stats = CryptoLedger.get_chain_stats()
        ledger_blocks = stats.get("total_blocks", 0)
    except Exception as e:
        db_ok = False
        error_msg = str(e)

    status_code = 200 if db_ok else 503
    return jsonify({
        "status": "healthy" if db_ok else "unhealthy",
        "app_name": "ForensicChain",
        "version": "7.0.0",
        "timestamp_utc": datetime.utcnow().isoformat(),
        "database": "connected" if db_ok else f"error: {error_msg}",
        "ledger_blocks": ledger_blocks,
    }), status_code
