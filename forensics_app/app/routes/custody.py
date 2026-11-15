"""
app/routes/custody.py - Chain of Custody Routes
"""
from flask import Blueprint, render_template
from app.models.custody import CustodyEvent
from app.models.evidence import Evidence

custody_bp = Blueprint("custody", __name__)


@custody_bp.route("/")
def custody_log():
    """
    Display the full chain-of-custody log.
    Shows all custody events across all evidence items, ordered by time.
    """
    events = (
        CustodyEvent.query
        .order_by(CustodyEvent.event_timestamp.desc())
        .all()
    )
    total = CustodyEvent.query.count()
    return render_template(
        "custody/log.html",
        page_title="Chain of Custody",
        events=events,
        total=total,
    )


@custody_bp.route("/evidence/<evidence_id>")
def custody_for_evidence(evidence_id):
    """Show custody events for a specific evidence item."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    events = (
        CustodyEvent.query
        .filter_by(evidence_id=evidence_id)
        .order_by(CustodyEvent.event_timestamp.asc())
        .all()
    )
    return render_template(
        "custody/evidence_chain.html",
        page_title=f"Custody Chain: {evidence_id}",
        evidence=evidence,
        events=events,
    )
