"""
app/routes/analysis.py - Evidence-Grounded Forensic Chatbox & Verification Workspace
====================================================================================
Phase 5/6/7 — Multi-Tenant Forensic Chat Assistant & Cryptographic Verification

Features:
  - Guided 4-Step Student & Non-Expert Investigation Assistant
  - Strict grounding in real evidence files (zero fake messages)
  - Interactive Q&A with prompt chips & evidence citation
  - Multi-tenant data isolation per user
"""
import os
from datetime import datetime
from typing import Optional
from flask import Blueprint, render_template, request, jsonify, session, current_app, abort

from app import db
from app.models.evidence import Evidence
from app.models.investigation import Investigation
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.forensics import extract_artifacts
from app.forensics.chat_assistant import query_forensic_evidence
from app.utils.security import login_required, get_current_user, filter_cases_by_user, filter_evidence_by_user

analysis_bp = Blueprint("analysis", __name__)


@analysis_bp.route("/")
@analysis_bp.route("/case/<case_id>")
@login_required
def analysis_home(case_id: Optional[str] = None):
    """
    Corporate Forensic Verification Workspace & 4-Step Interactive Chatbox.
    All data is isolated by user and strictly grounded in real evidence.
    Direct access to /analysis/case/<case_id> returns 403 if unauthorized.
    """
    user = get_current_user()

    # User-isolated cases
    case_query = filter_cases_by_user(Investigation.query, user)
    cases = case_query.order_by(Investigation.created_at.desc()).all()

    selected_case_id = case_id or request.args.get("case_id", "").strip()
    selected_case = None

    if selected_case_id:
        if user and not user.can_access_case(selected_case_id):
            abort(403)
        selected_case = case_query.filter_by(case_id=selected_case_id).first()

    if not selected_case and cases:
        selected_case = cases[0]

    # Calculate case-level metrics for case list
    case_summaries = []
    for c in cases:
        ev_items = filter_evidence_by_user(Evidence.query.filter_by(case_id=c.case_id), user).all()
        case_summaries.append({
            "case": c,
            "evidence_count": len(ev_items),
            "date_formatted": c.created_at.strftime("%b %d, %Y") if c.created_at else "—",
        })

    # Evidence linked to selected case
    linked_evidence = []
    selected_evidence = None
    extraction = None

    if selected_case:
        linked_evidence = filter_evidence_by_user(
            Evidence.query.filter_by(case_id=selected_case.case_id), user
        ).order_by(Evidence.upload_timestamp.desc()).all()

        selected_ev_id = request.args.get("evidence_id", "").strip()
        if selected_ev_id and selected_ev_id != "ALL":
            for ev in linked_evidence:
                if ev.evidence_id == selected_ev_id:
                    selected_evidence = ev
                    break

        if not selected_evidence and linked_evidence:
            selected_evidence = linked_evidence[0]

        if selected_evidence:
            candidate_paths = [
                selected_evidence.storage_path,
                os.path.join("forensics_app", selected_evidence.storage_path) if selected_evidence.storage_path else "",
                os.path.join("D:\\project\\forensics_app", selected_evidence.storage_path) if selected_evidence.storage_path else "",
                os.path.join("D:\\project", selected_evidence.storage_path) if selected_evidence.storage_path else "",
            ]
            valid_path = None
            for p in candidate_paths:
                if p and os.path.exists(p):
                    valid_path = p
                    break

            if valid_path:
                try:
                    extraction = extract_artifacts(
                        valid_path,
                        evidence_id=selected_evidence.evidence_id,
                        filename=selected_evidence.filename,
                    )
                except Exception:
                    extraction = None

    # Blockchain Verification Information
    ledger_block = None
    if selected_case:
        ledger_block = LedgerBlock.query.filter(
            (LedgerBlock.evidence_id == selected_case.case_id) |
            (LedgerBlock.evidence_id == (selected_evidence.evidence_id if selected_evidence else ""))
        ).order_by(LedgerBlock.block_index.desc()).first()

    if not ledger_block:
        ledger_block = LedgerBlock.query.order_by(LedgerBlock.block_index.desc()).first()

    ledger_verification = CryptoLedger.verify_ledger()
    chain_stats = CryptoLedger.get_chain_stats()

    return render_template(
        "analysis/home.html",
        page_title="Forensic Investigation & Chat Assistant",
        cases=cases,
        case_summaries=case_summaries,
        selected_case=selected_case,
        linked_evidence=linked_evidence,
        selected_evidence=selected_evidence,
        extraction=extraction,
        ledger_block=ledger_block,
        ledger_verification=ledger_verification,
        chain_stats=chain_stats,
    )


# ---------------------------------------------------------------------------
# Interactive Chat API Endpoints
# ---------------------------------------------------------------------------

@analysis_bp.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    """
    Asynchronous Q&A endpoint for the guided forensic chat assistant.
    Strictly answers from real parsed evidence artifacts or returns 'Insufficient evidence'.
    """
    data = request.get_json(silent=True) or request.form
    case_id = data.get("case_id", "").strip()
    evidence_id = data.get("evidence_id", "").strip()
    message = data.get("message", "").strip()

    if not message:
        return jsonify({
            "status": "error",
            "response": "Please enter a question or click a recommended prompt chip.",
            "evidence_sources": [],
            "timestamps": [],
            "quotes": [],
            "sha256_hash": "N/A",
            "confidence": "Low",
            "limitations": "Empty query received.",
        }), 400

    user = get_current_user()
    result = query_forensic_evidence(
        case_id=case_id,
        evidence_id=evidence_id,
        query_text=message,
        user=user,
    )

    if "Access Denied" in result.get("response", ""):
        return jsonify(result), 403

    # Maintain conversation log in session for user convenience
    if "chat_history" not in session:
        session["chat_history"] = []

    history_item = {
        "timestamp": datetime.utcnow().strftime("%H:%M:%S UTC"),
        "user_message": message,
        "case_id": case_id,
        "evidence_id": evidence_id,
        "bot_response": result.get("response", ""),
        "confidence": result.get("confidence", "High"),
        "quotes": result.get("quotes", []),
        "sha256_hash": result.get("sha256_hash", "N/A"),
    }
    # Keep last 20 messages in session
    sess_hist = session["chat_history"]
    sess_hist.append(history_item)
    session["chat_history"] = sess_hist[-20:]
    session.modified = True

    return jsonify(result), 200


@analysis_bp.route("/api/case-evidence/<case_id>")
@login_required
def api_case_evidence(case_id: str):
    """
    Returns user-accessible evidence items linked to the specified case
    to dynamically populate the Step 2 Evidence dropdown in the chatbox.
    """
    user = get_current_user()
    if not user or not user.can_access_case(case_id):
        return jsonify({"error": "Forbidden", "items": []}), 403

    evidence_items = filter_evidence_by_user(
        Evidence.query.filter_by(case_id=case_id), user
    ).order_by(Evidence.upload_timestamp.desc()).all()

    items = [
        {
            "evidence_id": e.evidence_id,
            "filename": e.original_filename or e.filename,
            "platform": e.source_platform or "Generic",
            "sha256": e.sha256_hash,
            "file_size": e.file_size,
        }
        for e in evidence_items
    ]
    return jsonify({"case_id": case_id, "total": len(items), "items": items}), 200


@analysis_bp.route("/api/reset-chat", methods=["POST"])
@login_required
def api_reset_chat():
    """Clear session chat history for a fresh start."""
    session.pop("chat_history", None)
    session.modified = True
    return jsonify({"status": "success", "message": "Chat conversation reset."}), 200


@analysis_bp.route("/insider-threat")
@login_required
def insider_threat():
    """Insider Threat Investigation module filtered by user access."""
    user = get_current_user()
    investigations = filter_cases_by_user(Investigation.query, user).order_by(Investigation.created_at.desc()).all()
    critical = filter_cases_by_user(Investigation.query.filter_by(severity="critical"), user).count()
    active = filter_cases_by_user(Investigation.query.filter_by(status="active"), user).count()
    return render_template(
        "analysis/insider_threat.html",
        page_title="Insider Threat Investigation",
        investigations=investigations,
        critical_count=critical,
        active_count=active,
    )
