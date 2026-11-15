"""
app/routes/main.py - Main / Dashboard Routes & System Health Check
==================================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
"""
from datetime import datetime
from flask import Blueprint, render_template, jsonify, current_app

from app import db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation
from app.blockchain.ledger import CryptoLedger
from app.utils.security import login_required

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
@main_bp.route("/dashboard")
@login_required
def dashboard():
    """
    Overview dashboard — aggregates key statistics across the platform.
    Shows summary cards, recent evidence, recent custody events, and active investigations.
    """
    total_evidence = Evidence.query.count()
    verified_evidence = Evidence.query.filter_by(status="verified").count()
    pending_evidence = Evidence.query.filter_by(status="pending").count()
    under_analysis = Evidence.query.filter_by(status="under_analysis").count()

    total_investigations = Investigation.query.count()
    active_investigations = Investigation.query.filter_by(status="active").count()
    critical_cases = Investigation.query.filter_by(severity="critical").count()

    total_custody_events = CustodyEvent.query.count()

    recent_evidence = (
        Evidence.query
        .order_by(Evidence.upload_timestamp.desc())
        .limit(5)
        .all()
    )

    recent_custody = (
        CustodyEvent.query
        .order_by(CustodyEvent.event_timestamp.desc())
        .limit(8)
        .all()
    )

    active_cases = (
        Investigation.query
        .filter_by(status="active")
        .order_by(Investigation.created_at.desc())
        .all()
    )

    stats = {
        "total_evidence": total_evidence,
        "verified_evidence": verified_evidence,
        "pending_evidence": pending_evidence,
        "under_analysis": under_analysis,
        "total_investigations": total_investigations,
        "active_investigations": active_investigations,
        "critical_cases": critical_cases,
        "total_custody_events": total_custody_events,
    }

    return render_template(
        "dashboard.html",
        page_title="Overview Dashboard",
        stats=stats,
        recent_evidence=recent_evidence,
        recent_custody=recent_custody,
        active_cases=active_cases,
    )


@main_bp.route("/timeline")
@login_required
def timeline():
    """Investigation activity timeline — all custody events ordered by time."""
    events = (
        CustodyEvent.query
        .order_by(CustodyEvent.event_timestamp.desc())
        .all()
    )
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
