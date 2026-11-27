"""
app/routes/custody.py - Chain of Custody & Cryptographic Verification Timeline
==============================================================================
Provides end-to-end auditability and multi-stage custody visualization.
"""
from flask import Blueprint, render_template, request
from app.models.custody import CustodyEvent
from app.models.evidence import Evidence
from app.models.user import ROLE_ADMINISTRATOR, ROLE_AUDITOR
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.security import (
    login_required,
    get_current_user,
    filter_evidence_by_user,
    get_user_accessible_case_ids,
    evidence_access_required,
)

custody_bp = Blueprint("custody", __name__)


@custody_bp.route("/")
@login_required
def custody_log():
    """
    Display the chain-of-custody log filtered per authorized user.
    Includes the 4-Stage Connected Forensic Timeline and chronological events table.
    """
    user = get_current_user()
    all_evidence = filter_evidence_by_user(Evidence.query, user).order_by(Evidence.upload_timestamp.desc()).all()
    selected_evidence_id = request.args.get("evidence_id", "").strip()

    selected_evidence = None
    if selected_evidence_id:
        selected_evidence = filter_evidence_by_user(Evidence.query.filter_by(evidence_id=selected_evidence_id), user).first()

    if not selected_evidence and all_evidence:
        selected_evidence = all_evidence[0]

    # Filter custody events
    if user and user.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR):
        events = CustodyEvent.query.order_by(CustodyEvent.event_timestamp.desc()).all()
    else:
        accessible_case_ids = get_user_accessible_case_ids(user)
        accessible_ev_ids = [e.evidence_id for e in all_evidence]
        from sqlalchemy import or_
        conds = []
        if accessible_ev_ids:
            conds.append(CustodyEvent.evidence_id.in_(accessible_ev_ids))
        if accessible_case_ids:
            conds.append(CustodyEvent.evidence_id.in_(accessible_case_ids))
        if user:
            conds.append(CustodyEvent.performed_by == user.username)
            conds.append(CustodyEvent.performed_by == user.full_name)
        events = CustodyEvent.query.filter(or_(*conds)).order_by(CustodyEvent.event_timestamp.desc()).all() if conds else []

    total = len(events)

    # Blockchain link for timeline
    ledger_block = None
    if selected_evidence:
        ledger_block = LedgerBlock.query.filter_by(evidence_id=selected_evidence.evidence_id).order_by(LedgerBlock.block_index.desc()).first()
    if not ledger_block:
        ledger_block = LedgerBlock.query.order_by(LedgerBlock.block_index.desc()).first()

    chain_stats = CryptoLedger.get_chain_stats()
    ledger_valid = CryptoLedger.verify_ledger().is_valid

    return render_template(
        "custody/log.html",
        page_title="Chain of Custody & Evidence Verification",
        events=events,
        total=total,
        all_evidence=all_evidence,
        selected_evidence=selected_evidence,
        ledger_block=ledger_block,
        chain_stats=chain_stats,
        ledger_valid=ledger_valid,
    )


@custody_bp.route("/evidence/<evidence_id>")
@login_required
@evidence_access_required
def custody_for_evidence(evidence_id):
    """Show custody events and 4-stage timeline for a specific evidence item."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    events = (
        CustodyEvent.query
        .filter_by(evidence_id=evidence_id)
        .order_by(CustodyEvent.event_timestamp.asc())
        .all()
    )

    ledger_block = LedgerBlock.query.filter_by(evidence_id=evidence.evidence_id).order_by(LedgerBlock.block_index.desc()).first()
    if not ledger_block:
        ledger_block = LedgerBlock.query.order_by(LedgerBlock.block_index.desc()).first()

    chain_stats = CryptoLedger.get_chain_stats()
    ledger_valid = CryptoLedger.verify_ledger().is_valid

    return render_template(
        "custody/evidence_chain.html",
        page_title=f"Custody Chain: {evidence_id}",
        evidence=evidence,
        events=events,
        ledger_block=ledger_block,
        chain_stats=chain_stats,
        ledger_valid=ledger_valid,
    )
    """Show custody events and 4-stage timeline for a specific evidence item."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    events = (
        CustodyEvent.query
        .filter_by(evidence_id=evidence_id)
        .order_by(CustodyEvent.event_timestamp.asc())
        .all()
    )

    ledger_block = LedgerBlock.query.filter_by(evidence_id=evidence.evidence_id).order_by(LedgerBlock.block_index.desc()).first()
    if not ledger_block:
        ledger_block = LedgerBlock.query.order_by(LedgerBlock.block_index.desc()).first()

    chain_stats = CryptoLedger.get_chain_stats()
    ledger_valid = CryptoLedger.verify_ledger().is_valid

    return render_template(
        "custody/evidence_chain.html",
        page_title=f"Custody Chain: {evidence_id}",
        evidence=evidence,
        events=events,
        ledger_block=ledger_block,
        chain_stats=chain_stats,
        ledger_valid=ledger_valid,
    )
