"""
app/routes/analysis.py - Forensic Analysis Routes
"""
from flask import Blueprint, render_template
from app.models.evidence import Evidence
from app.models.investigation import Investigation

analysis_bp = Blueprint("analysis", __name__)


@analysis_bp.route("/")
def analysis_home():
    """Forensic Analysis module overview."""
    evidence_items = Evidence.query.order_by(Evidence.upload_timestamp.desc()).all()
    investigations = Investigation.query.order_by(Investigation.created_at.desc()).all()
    return render_template(
        "analysis/home.html",
        page_title="Forensic Analysis",
        evidence_items=evidence_items,
        investigations=investigations,
    )


@analysis_bp.route("/insider-threat")
def insider_threat():
    """Insider Threat Investigation module."""
    investigations = Investigation.query.order_by(Investigation.created_at.desc()).all()
    critical = Investigation.query.filter_by(severity="critical").count()
    active = Investigation.query.filter_by(status="active").count()
    return render_template(
        "analysis/insider_threat.html",
        page_title="Insider Threat Investigation",
        investigations=investigations,
        critical_count=critical,
        active_count=active,
    )
