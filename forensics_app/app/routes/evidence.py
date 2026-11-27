"""
app/routes/evidence.py - Evidence Management Routes
Handles evidence listing, uploading, detail view, and hash verification.
Phase 2: All custody events now append a cryptographic block to the ledger.
"""
import os
from datetime import datetime
from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, current_app, jsonify, Response, send_file
)
import io
from app import db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.file_utils import (
    allowed_file, generate_evidence_id,
    safe_save_file, compute_sha256, compute_sha256_stream, format_bytes
)
from app.utils.forensics import (
    verify_evidence_file_integrity,
    compare_evidence_files,
    export_audit_log_json,
    export_audit_log_csv,
    generate_forensic_pdf_report,
)
from app.utils.security import (
    login_required,
    get_current_user,
    filter_evidence_by_user,
    filter_cases_by_user,
    get_user_accessible_case_ids,
    evidence_access_required,
)

evidence_bp = Blueprint("evidence", __name__)


@evidence_bp.route("/")
@login_required
def list_evidence():
    """Display the full evidence inventory table filtered per authorized user."""
    user = get_current_user()
    page = request.args.get("page", 1, type=int)
    per_page = current_app.config.get("ITEMS_PER_PAGE", 20)
    status_filter = request.args.get("status", "")
    case_filter = request.args.get("case_id", "")

    query = filter_evidence_by_user(Evidence.query, user)
    if status_filter:
        query = query.filter_by(status=status_filter)
    if case_filter:
        query = query.filter_by(case_id=case_filter)

    evidence_list = (
        query.order_by(Evidence.upload_timestamp.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    # Collect accessible unique case IDs for the filter dropdown
    case_ids = get_user_accessible_case_ids(user)

    return render_template(
        "evidence/list.html",
        page_title="Evidence Management",
        evidence_list=evidence_list,
        case_ids=case_ids,
        status_filter=status_filter,
        case_filter=case_filter,
    )


@evidence_bp.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    """
    Evidence upload form.
    - GET:  Renders the upload form.
    - POST: Validates, saves the file, computes SHA-256, stores metadata in DB,
            and records a 'created' custody event.

    Security controls:
      - File extension whitelist enforced.
      - Max file size enforced by Flask config MAX_CONTENT_LENGTH.
      - Filename sanitized with Werkzeug's secure_filename.
      - Uploaded files are NEVER executed and set to read-only.
      - User ownership bound to evidence record.
    """
    user = get_current_user()
    if request.method == "POST":
        # --- Input validation ---
        if "evidence_file" not in request.files:
            flash("No file selected for upload.", "danger")
            return redirect(url_for("evidence.upload"))

        file = request.files["evidence_file"]
        if file.filename == "":
            flash("No file selected.", "danger")
            return redirect(url_for("evidence.upload"))

        allowed = current_app.config["ALLOWED_EXTENSIONS"]
        if not allowed_file(file.filename, allowed):
            flash(
                f"File type not permitted. Allowed types: {', '.join(sorted(allowed))}",
                "danger"
            )
            return redirect(url_for("evidence.upload"))

        # Collect form fields with defaults
        uploaded_by = (request.form.get("uploaded_by") or (user.username if user else "Unknown Investigator")).strip()
        case_id = request.form.get("case_id", "CASE-UNASSIGNED").strip()
        source_platform = request.form.get("source_platform", "Unknown").strip()
        notes = request.form.get("notes", "").strip()

        # Authorization check: verify user has access to target case
        if case_id and case_id != "CASE-UNASSIGNED" and user:
            if not user.can_access_case(case_id):
                flash(f"Access Denied: You cannot assign evidence to case '{case_id}' because you do not have permission to access it.", "danger")
                return redirect(url_for("evidence.upload"))

        # Phase 6: Acquisition Metadata
        acquisition_method = request.form.get("acquisition_method", "Logical Forensics Export").strip()
        acquisition_tool = request.form.get("acquisition_tool", "ForensicChain Evidence Ingestion Engine").strip()
        acquisition_examiner = request.form.get("acquisition_examiner", uploaded_by).strip()
        source_description = request.form.get("source_description", "").strip()

        if not uploaded_by:
            flash("Investigator name is required.", "danger")
            return redirect(url_for("evidence.upload"))

        try:
            upload_folder = current_app.config["UPLOAD_FOLDER"]

            # Compute hash BEFORE saving (stream-based, no execution risk)
            sha256_hash = compute_sha256_stream(file.stream)

            # Safely save the file to disk
            safe_name, storage_path = safe_save_file(file, upload_folder, file.filename)

            # Phase 7: Enforce read-only file attribute on stored evidence
            from app.utils.forensics import make_evidence_read_only
            make_evidence_read_only(storage_path)

            # Get actual file size from disk
            file_size = os.path.getsize(storage_path)

            # Determine file extension
            file_type = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else "unknown"

            # Generate a unique evidence ID
            evidence_id = generate_evidence_id()

            # Persist evidence metadata to the database
            evidence = Evidence(
                evidence_id=evidence_id,
                case_id=case_id,
                owner_id=user.id if user else None,
                filename=safe_name,
                original_filename=file.filename,
                file_type=file_type,
                file_size=file_size,
                sha256_hash=sha256_hash,
                storage_path=storage_path,
                source_platform=source_platform,
                status="pending",
                uploaded_by=uploaded_by,
                upload_timestamp=datetime.utcnow(),
                notes=notes,
                acquisition_method=acquisition_method,
                acquisition_tool=acquisition_tool,
                acquisition_examiner=acquisition_examiner,
                source_description=source_description,
                acquisition_timestamp=datetime.utcnow(),
            )
            db.session.add(evidence)

            # Record custody event: 'created'
            custody_event = CustodyEvent(
                evidence_id=evidence_id,
                action="created",
                performed_by=uploaded_by,
                event_detail=f"Evidence item created. Original filename: {file.filename}. SHA-256 recorded.",
                event_timestamp=datetime.utcnow(),
                previous_event_hash="0" * 64,
                event_hash="pending_blockchain_integration",
            )
            db.session.add(custody_event)
            db.session.commit()

            # --- Phase 2: Append a cryptographic block to the ledger ---
            try:
                from app.blockchain.ledger import CryptoLedger
                block = CryptoLedger.append_block(
                    evidence_id      = evidence_id,
                    action           = "created",
                    performed_by     = uploaded_by,
                    event_detail     = f"Evidence created. File: {file.filename}. SHA-256: {sha256_hash[:16]}…",
                    custody_event_id = custody_event.id,
                )
                custody_event.event_hash          = block.block_hash
                custody_event.previous_event_hash = block.previous_hash
                db.session.commit()
                from app.utils.audit import record_audit_event
                record_audit_event(
                    action="EVIDENCE_UPLOADED",
                    target_resource=f"evidence:{evidence_id}",
                    result="SUCCESS",
                    metadata={
                        "filename": file.filename,
                        "sha256": sha256_hash,
                        "file_size": file_size,
                        "case_id": case_id,
                        "acquisition_method": acquisition_method,
                    },
                    user_id=uploaded_by,
                )
                flash(
                    f"Evidence {evidence_id} uploaded. SHA-256 recorded. "
                    f"Ledger block #{block.block_index} sealed (hash: {block.block_hash[:16]}…).",
                    "success"
                )
            except Exception as ledger_exc:
                current_app.logger.warning(f"Ledger append failed for {evidence_id}: {ledger_exc}")
                flash(
                    f"Evidence {evidence_id} uploaded. SHA-256 recorded. "
                    "Warning: Ledger block could not be appended — check server logs.",
                    "warning"
                )

            if request.form.get("return_to_case") and case_id != "CASE-UNASSIGNED":
                return redirect(url_for("investigation.case_detail", case_id=case_id))
            return redirect(url_for("evidence.detail", evidence_id=evidence_id))

        except Exception as exc:
            db.session.rollback()
            current_app.logger.error(f"Evidence upload failed: {exc}")
            flash(f"Upload failed: {str(exc)}", "danger")
            return redirect(url_for("evidence.upload"))

    # GET — render upload form with accessible cases populated
    accessible_cases = filter_cases_by_user(Investigation.query, user).order_by(Investigation.created_at.desc()).all()
    preselected_case_id = request.args.get("case_id", "").strip()
    return render_template(
        "evidence/upload.html",
        page_title="Upload Evidence",
        accessible_cases=accessible_cases,
        preselected_case_id=preselected_case_id,
    )


@evidence_bp.route("/<evidence_id>")
@login_required
@evidence_access_required
def detail(evidence_id):
    """Detail view for a single evidence item, including its custody chain."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    custody_events = (
        CustodyEvent.query
        .filter_by(evidence_id=evidence_id)
        .order_by(CustodyEvent.event_timestamp.asc())
        .all()
    )

    # Record an 'accessed' custody event
    access_event = CustodyEvent(
        evidence_id=evidence_id,
        action="accessed",
        performed_by="System / Dashboard View",
        event_detail="Evidence record viewed in the investigation dashboard.",
        event_timestamp=datetime.utcnow(),
        previous_event_hash="0" * 64,
        event_hash="pending_blockchain_integration",
    )
    evidence.last_accessed = datetime.utcnow()
    db.session.add(access_event)
    db.session.commit()

    # Phase 2: Record accessed block in cryptographic ledger
    try:
        from app.blockchain.ledger import CryptoLedger
        block = CryptoLedger.append_block(
            evidence_id=evidence_id,
            action="accessed",
            performed_by="System / Dashboard View",
            event_detail="Evidence record viewed in the investigation dashboard.",
            custody_event_id=access_event.id,
        )
        access_event.event_hash = block.block_hash
        access_event.previous_event_hash = block.previous_hash
        db.session.commit()

        from app.utils.audit import record_audit_event
        record_audit_event(
            action="EVIDENCE_ACCESSED",
            target_resource=f"evidence:{evidence_id}",
            result="SUCCESS",
            metadata={"evidence_id": evidence_id, "case_id": evidence.case_id},
        )
    except Exception as exc:
        current_app.logger.warning(f"Ledger append failed for access: {exc}")

    return render_template(
        "evidence/detail.html",
        page_title=f"Evidence: {evidence_id}",
        evidence=evidence,
        custody_events=custody_events,
    )


@evidence_bp.route("/<evidence_id>/download")
@login_required
@evidence_access_required
def download_evidence(evidence_id):
    """Secure direct download for raw evidence files."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    if not evidence.storage_path or not os.path.exists(evidence.storage_path):
        flash("Physical evidence file missing from storage.", "danger")
        return redirect(url_for("evidence.detail", evidence_id=evidence_id))
    return send_file(
        evidence.storage_path,
        as_attachment=True,
        download_name=evidence.original_filename or evidence.filename
    )


@evidence_bp.route("/<evidence_id>/verify", methods=["POST"])
@login_required
@evidence_access_required
def verify_hash(evidence_id):
    """
    Re-compute the SHA-256 hash of a stored evidence file and compare it
    to the recorded hash. Returns a JSON response indicating integrity status (PASS / FAIL).
    Updates evidence status and appends a sealed block to the cryptographic ledger.
    """
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()

    # If physical file does not exist on disk
    if not evidence.storage_path or not os.path.exists(evidence.storage_path):
        return jsonify({
            "evidence_id": evidence_id,
            "status": "FAIL",
            "is_match": False,
            "recorded_hash": evidence.sha256_hash,
            "current_hash": None,
            "message": "Physical file not found on disk. (Synthetic record or missing file)."
        }), 200

    result = verify_evidence_file_integrity(evidence, actor="Lead Forensic Investigator")
    return jsonify(result), 200


@evidence_bp.route("/<evidence_id>/verify-advanced", methods=["POST"])
@login_required
@evidence_access_required
def verify_hash_advanced(evidence_id):
    """
    Phase 7: Advanced Zero-Trust Evidence Authentication.
    Validates physical presence, file size, SHA-256 digest, acquisition metadata,
    and duplicate detection. Persists record in EvidenceVerificationLog.
    """
    from app.utils.forensics import verify_evidence_advanced
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    user = get_current_user()
    actor = user.username if user else "Lead Forensic Investigator"
    result = verify_evidence_advanced(evidence, actor=actor)
    return jsonify(result), 200


@evidence_bp.route("/<evidence_id>/compare", methods=["GET", "POST"])
@login_required
@evidence_access_required
def compare_file(evidence_id):
    """
    Original vs Modified File Integrity Comparison.
    - GET: Shows baseline vs current on-disk state.
    - POST: Compares baseline against an investigator-provided candidate file.
    """
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    candidate_result = None

    if request.method == "POST":
        if "candidate_file" in request.files and request.files["candidate_file"].filename != "":
            cand_file = request.files["candidate_file"]
            candidate_result = compare_evidence_files(
                evidence,
                candidate_file_stream=cand_file.stream,
                candidate_filename=cand_file.filename,
            )
        else:
            flash("Please choose a candidate file to compare.", "warning")

    # If no custom candidate uploaded, default to checking current disk state
    if candidate_result is None:
        candidate_result = compare_evidence_files(evidence)

    return render_template(
        "evidence/compare.html",
        page_title=f"Integrity Comparison: {evidence_id}",
        evidence=evidence,
        comparison=candidate_result,
    )


@evidence_bp.route("/<evidence_id>/timeline")
@login_required
@evidence_access_required
def evidence_timeline(evidence_id):
    """Forensic Custody Timeline for a specific evidence item."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    events = (
        CustodyEvent.query
        .filter_by(evidence_id=evidence_id)
        .order_by(CustodyEvent.event_timestamp.asc())
        .all()
    )
    blocks = (
        LedgerBlock.query
        .filter(LedgerBlock.evidence_id == evidence_id, LedgerBlock.block_index >= 0)
        .order_by(LedgerBlock.block_index.asc())
        .all()
    )
    return render_template(
        "evidence/timeline.html",
        page_title=f"Custody Timeline: {evidence_id}",
        evidence=evidence,
        events=events,
        blocks=blocks,
    )


@evidence_bp.route("/<evidence_id>/audit/json")
@login_required
@evidence_access_required
def export_evidence_audit_json(evidence_id):
    """Export complete audit log for this evidence item as JSON."""
    Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    json_data = export_audit_log_json(evidence_id)
    return Response(
        json_data,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={evidence_id}_audit_log.json"}
    )


@evidence_bp.route("/<evidence_id>/audit/csv")
@login_required
@evidence_access_required
def export_evidence_audit_csv(evidence_id):
    """Export complete audit log for this evidence item as CSV."""
    Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    csv_data = export_audit_log_csv(evidence_id)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={evidence_id}_audit_log.csv"}
    )


@evidence_bp.route("/<evidence_id>/report/pdf")
@login_required
@evidence_access_required
def download_pdf_report(evidence_id):
    """Generate and download court-ready Forensic Integrity Report PDF."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    integrity_res = verify_evidence_file_integrity(evidence) if (evidence.storage_path and os.path.exists(evidence.storage_path)) else None
    pdf_bytes = generate_forensic_pdf_report(evidence, integrity_result=integrity_res)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=Forensic_Report_{evidence_id}.pdf"}
    )


@evidence_bp.route("/<evidence_id>/verification-history")
@login_required
@evidence_access_required
def verification_history(evidence_id):
    """Retrieve full verification history logs for a specific evidence item."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    logs = [log.to_dict() for log in evidence.verification_logs.all()]
    return jsonify({
        "evidence_id": evidence_id,
        "total_verifications": len(logs),
        "history": logs,
    })

