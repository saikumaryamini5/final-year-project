"""
app/routes/reports.py - Forensic Reports, Cryptographic Verification & Audit Export
===================================================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
"""
import io
import os
import hashlib
from pathlib import Path
from datetime import datetime
from flask import Blueprint, render_template, request, Response, send_file, flash, redirect, url_for, jsonify, current_app, abort

from app import db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation
from app.models.user import ExportedReport, ROLE_ADMINISTRATOR, ROLE_AUDITOR
from app.utils.forensics import (
    export_audit_log_json,
    export_audit_log_csv,
    generate_forensic_pdf_report,
)
from app.forensics.report_signer import verify_exported_report
from app.utils.audit import record_audit_event
from app.utils.security import (
    login_required,
    permission_required,
    get_current_user,
    filter_cases_by_user,
    filter_evidence_by_user,
    filter_reports_by_user,
    evidence_access_required,
)

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/")
@login_required
def reports_home():
    """Reports module — summary statistics and export options filtered per user."""
    user = get_current_user()

    ev_query = filter_evidence_by_user(Evidence.query, user)
    case_query = filter_cases_by_user(Investigation.query, user)
    rep_query = filter_reports_by_user(ExportedReport.query, user)

    total_evidence = ev_query.count()
    total_investigations = case_query.count()
    verified = filter_evidence_by_user(Evidence.query.filter_by(status="verified"), user).count()
    flagged = filter_evidence_by_user(Evidence.query.filter_by(status="flagged"), user).count()

    # Evidence by status
    statuses = ["pending", "verified", "under_analysis", "archived", "flagged"]
    status_counts = {s: filter_evidence_by_user(Evidence.query.filter_by(status=s), user).count() for s in statuses}

    # Evidence by platform
    platforms = ["Slack", "Microsoft Outlook", "Microsoft Teams", "Discord", "Network Monitor"]
    platform_counts = {
        p: filter_evidence_by_user(Evidence.query.filter_by(source_platform=p), user).count() for p in platforms
    }

    # Evidence and cases lists for report generation
    evidence_items = ev_query.order_by(Evidence.upload_timestamp.desc()).all()
    investigations = case_query.order_by(Investigation.created_at.desc()).all()
    recent_reports = rep_query.order_by(ExportedReport.generated_at.desc()).limit(10).all()

    total_events = CustodyEvent.query.count() if (user and user.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR)) else 0

    return render_template(
        "reports/home.html",
        page_title="Reports & Forensic Authentication",
        total_evidence=total_evidence,
        total_events=total_events,
        total_investigations=total_investigations,
        verified=verified,
        flagged=flagged,
        status_counts=status_counts,
        platform_counts=platform_counts,
        evidence_items=evidence_items,
        investigations=investigations,
        recent_reports=recent_reports,
    )


@reports_bp.route("/audit/json")
@login_required
def export_full_audit_json():
    """Export complete forensic audit trail in JSON format."""
    json_data = export_audit_log_json()
    record_audit_event(
        action="AUDIT_EXPORT_JSON",
        target_resource="system:audit_trail",
        result="SUCCESS",
    )
    return Response(
        json_data,
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=ForensicChain_System_Audit_Log.json"}
    )


@reports_bp.route("/audit/csv")
@login_required
def export_full_audit_csv():
    """Export complete forensic audit trail in CSV format."""
    csv_data = export_audit_log_csv()
    record_audit_event(
        action="AUDIT_EXPORT_CSV",
        target_resource="system:audit_trail",
        result="SUCCESS",
    )
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ForensicChain_System_Audit_Log.csv"}
    )


@reports_bp.route("/evidence/<evidence_id>/pdf")
@login_required
@evidence_access_required
def evidence_pdf_report(evidence_id):
    """Download official forensic report PDF for an evidence item."""
    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first_or_404()
    pdf_bytes = generate_forensic_pdf_report(evidence)
    record_audit_event(
        action="REPORT_DOWNLOADED",
        target_resource=f"evidence:{evidence_id}",
        result="SUCCESS",
        metadata={"type": "single_evidence_pdf", "evidence_id": evidence_id},
    )
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{evidence_id}_Forensic_Integrity_Report.pdf",
    )


@reports_bp.route("/verify", methods=["GET", "POST"])
@login_required
def verify_report_endpoint():
    """
    Cryptographic Report Authentication & Integrity Verification.
    Validates:
      1. Report file integrity
      2. Report SHA-256 hash
      3. Digital signature (RSA-SHA256)
      4. Referenced evidence SHA-256 integrity
      5. Associated blockchain ledger records
    Does not modify the report during verification.
    """
    result = None
    if request.method == "POST":
        report_id = request.form.get("report_id", "").strip()
        uploaded_file = request.files.get("report_file")
        file_bytes = None

        if uploaded_file and uploaded_file.filename != "":
            file_bytes = uploaded_file.read()
            # If report_id wasn't provided, try finding matching record by hash
            if not report_id:
                computed_hash = hashlib.sha256(file_bytes).hexdigest()
                rep = ExportedReport.query.filter_by(sha256_hash=computed_hash).first()
                if rep:
                    report_id = rep.report_id

        if not report_id:
            flash("Please specify a Report ID or select an exported report file.", "warning")
            return redirect(url_for("reports.verify_report_endpoint"))

        result = verify_exported_report(report_id, file_bytes=file_bytes)

        record_audit_event(
            action="REPORT_VERIFIED",
            target_resource=f"report:{report_id}",
            result="SUCCESS" if result.get("overall_status") in ("AUTHENTICATED", "UNAUTHENTICATED_UNSIGNED") else "FAILURE",
            metadata={
                "report_id": report_id,
                "overall_status": result.get("overall_status"),
                "signature_status": result.get("signature_status"),
                "file_integrity": result.get("file_integrity"),
            },
        )

        if request.is_json:
            return jsonify(result)

    user = get_current_user()
    recent_reports = filter_reports_by_user(ExportedReport.query, user).order_by(ExportedReport.generated_at.desc()).limit(15).all()
    return render_template(
        "reports/verify.html",
        page_title="Cryptographic Report Authentication",
        result=result,
        recent_reports=recent_reports,
    )


@reports_bp.route("/<report_id>/download")
@login_required
def download_exported_report(report_id: str):
    """Download a previously generated, signed forensic report."""
    user = get_current_user()
    rep = ExportedReport.query.filter_by(report_id=report_id).first_or_404()

    if user and user.role not in (ROLE_ADMINISTRATOR, ROLE_AUDITOR):
        if rep.case_id:
            if not user.can_access_case(rep.case_id):
                abort(403)
        else:
            if rep.user_id and rep.user_id != user.id and rep.generated_by not in (user.username, user.full_name):
                abort(403)

    p = Path(rep.file_path)
    if not p.exists():
        flash("Report file not found on disk.", "danger")
        return redirect(url_for("reports.reports_home"))

    record_audit_event(
        action="REPORT_DOWNLOADED",
        target_resource=f"report:{report_id}",
        result="SUCCESS",
        metadata={"filename": rep.filename, "case_id": rep.case_id},
    )

    return send_file(
        p,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=rep.filename,
    )
