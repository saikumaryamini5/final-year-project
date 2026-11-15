"""
app/utils/forensics.py - Forensic Evidence Integrity & Audit Reporting Utilities
================================================================================
Phase 3 — Evidence Integrity Verification, File Comparison, Audit Export & PDF Reports

Responsibilities:
  - Cryptographic file re-verification (PASS / FAIL)
  - Original vs candidate file integrity comparison
  - Audit log serialization (JSON and CSV)
  - Official forensic integrity report generation (PDF via ReportLab)
"""
import csv
import io
import json
import os
from datetime import datetime
from typing import Optional, Tuple, Dict, Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

from app import db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.file_utils import compute_sha256, compute_sha256_stream, format_bytes


# ---------------------------------------------------------------------------
# 1. Evidence SHA-256 Re-Verification (Live Disk vs Baseline)
# ---------------------------------------------------------------------------

def verify_evidence_file_integrity(evidence: Evidence, actor: str = "Forensics Verification Module") -> Dict[str, Any]:
    """
    Independently re-computes the SHA-256 digest of the physical evidence file
    on disk and compares it to the baseline hash stored at upload.

    Updates evidence status and seals an immutable block in the ledger.
    Never silently repairs tampered evidence.

    Returns:
        dict containing:
          - status: 'PASS' | 'FAIL'
          - is_match: bool
          - recorded_hash: str
          - current_hash: str | None
          - recorded_size: int
          - current_size: int | None
          - size_match: bool
          - message: str
          - timestamp: str (ISO)
    """
    timestamp_str = datetime.utcnow().isoformat()
    result = {
        "evidence_id": evidence.evidence_id,
        "filename": evidence.original_filename or evidence.filename,
        "recorded_hash": evidence.sha256_hash,
        "current_hash": None,
        "recorded_size": evidence.file_size,
        "current_size": None,
        "size_match": False,
        "is_match": False,
        "status": "FAIL",
        "message": "",
        "timestamp": timestamp_str,
    }

    # Verify physical file existence
    if not evidence.storage_path or not os.path.exists(evidence.storage_path):
        result["message"] = (
            "CRITICAL: Physical evidence file not found on disk at stored path. "
            "File may have been deleted, moved, or is missing from disk storage."
        )
        result["status"] = "FAIL"
        evidence.status = "flagged"
        ce = CustodyEvent(
            evidence_id=evidence.evidence_id,
            action="flagged",
            performed_by=actor,
            event_detail="CRITICAL: Physical evidence file missing from disk during integrity audit.",
            event_timestamp=datetime.utcnow(),
            previous_event_hash="0" * 64,
            event_hash="pending_ledger",
        )
        db.session.add(ce)
        db.session.commit()
        try:
            block = CryptoLedger.append_block(
                evidence_id=evidence.evidence_id,
                action="flagged",
                performed_by=actor,
                event_detail="Integrity check FAILED: Evidence file missing from disk.",
                custody_event_id=ce.id,
            )
            ce.event_hash = block.block_hash
            ce.previous_event_hash = block.previous_hash
            db.session.commit()
        except Exception:
            pass
        return result

    try:
        current_hash = compute_sha256(evidence.storage_path)
        current_size = os.path.getsize(evidence.storage_path)

        result["current_hash"] = current_hash
        result["current_size"] = current_size
        result["size_match"] = (current_size == evidence.file_size)

        if current_hash == evidence.sha256_hash:
            # INTEGRITY CONFIRMED -> PASS
            result["is_match"] = True
            result["status"] = "PASS"
            result["message"] = (
                "INTEGRITY VERIFIED: Live on-disk SHA-256 hash matches the baseline recorded hash. "
                "File size is intact. No byte-level modifications detected."
            )

            evidence.status = "verified"
            evidence.last_accessed = datetime.utcnow()

            # Record custody event
            ce = CustodyEvent(
                evidence_id=evidence.evidence_id,
                action="verified",
                performed_by=actor,
                event_detail=f"Automated SHA-256 integrity re-verification PASSED. Hash: {current_hash[:16]}…",
                event_timestamp=datetime.utcnow(),
                previous_event_hash="0" * 64,
                event_hash="pending_ledger",
            )
            db.session.add(ce)
            db.session.commit()

            # Seal cryptographic block in the ledger
            try:
                block = CryptoLedger.append_block(
                    evidence_id=evidence.evidence_id,
                    action="verified",
                    performed_by=actor,
                    event_detail=f"Integrity check PASSED: Live SHA-256 verified against baseline.",
                    custody_event_id=ce.id,
                )
                ce.event_hash = block.block_hash
                ce.previous_event_hash = block.previous_hash
                db.session.commit()
            except Exception:
                pass

        else:
            # INTEGRITY BREACH -> FAIL
            result["is_match"] = False
            result["status"] = "FAIL"
            result["message"] = (
                f"CRITICAL INTEGRITY FAILURE: Live on-disk SHA-256 ({current_hash[:16]}…) does NOT "
                f"match baseline recorded hash ({evidence.sha256_hash[:16]}…). "
                "Evidence has been tampered with or corrupted on disk!"
            )

            evidence.status = "flagged"
            evidence.last_accessed = datetime.utcnow()

            # Record flagged custody event
            ce = CustodyEvent(
                evidence_id=evidence.evidence_id,
                action="flagged",
                performed_by=actor,
                event_detail=(
                    f"TAMPER DETECTED: Live SHA-256 ({current_hash[:16]}…) mismatch against "
                    f"recorded hash ({evidence.sha256_hash[:16]}…). Status flagged."
                ),
                event_timestamp=datetime.utcnow(),
                previous_event_hash="0" * 64,
                event_hash="pending_ledger",
            )
            db.session.add(ce)
            db.session.commit()

            # Seal cryptographic tamper event in ledger
            try:
                block = CryptoLedger.append_block(
                    evidence_id=evidence.evidence_id,
                    action="flagged",
                    performed_by=actor,
                    event_detail=f"Integrity check FAILED: Hash mismatch on disk. Flagged as tampered.",
                    custody_event_id=ce.id,
                )
                ce.event_hash = block.block_hash
                ce.previous_event_hash = block.previous_hash
                db.session.commit()
            except Exception:
                pass

    except Exception as exc:
        result["status"] = "FAIL"
        result["message"] = f"Verification execution error: {str(exc)}"

    # Phase 6: Record in EvidenceVerificationLog & Centralized AuditLog
    try:
        from app.models.user import EvidenceVerificationLog
        from app.utils.audit import record_audit_event
        vlog = EvidenceVerificationLog(
            evidence_id=evidence.evidence_id,
            examiner=actor,
            verification_timestamp=datetime.utcnow(),
            expected_hash=evidence.sha256_hash,
            calculated_hash=result.get("current_hash") or "MISSING_FILE",
            expected_size=evidence.file_size,
            actual_size=result.get("current_size"),
            status=result["status"],
            details=result.get("message"),
        )
        db.session.add(vlog)
        db.session.commit()
        record_audit_event(
            action="EVIDENCE_VERIFIED",
            target_resource=f"evidence:{evidence.evidence_id}",
            result="SUCCESS" if result["status"] == "PASS" else "FAILURE",
            metadata={
                "status": result["status"],
                "is_match": result.get("is_match"),
                "size_match": result.get("size_match"),
                "calculated_hash": result.get("current_hash"),
            },
            user_id=actor,
        )
    except Exception:
        pass

    return result


# ---------------------------------------------------------------------------
# 2. Original vs Modified File Integrity Comparison
# ---------------------------------------------------------------------------

def compare_evidence_files(
    baseline_evidence: Evidence,
    candidate_file_stream=None,
    candidate_filename: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Compares the baseline evidence file against either:
      a) A newly uploaded candidate file stream, OR
      b) The current file on disk if no candidate is provided.

    Returns structured comparison diagnostics with unambiguous PASS / FAIL status.
    """
    comparison = {
        "evidence_id": baseline_evidence.evidence_id,
        "baseline_filename": baseline_evidence.original_filename or baseline_evidence.filename,
        "candidate_filename": candidate_filename or "Current On-Disk File",
        "baseline_hash": baseline_evidence.sha256_hash,
        "candidate_hash": None,
        "baseline_size": baseline_evidence.file_size,
        "candidate_size": None,
        "size_difference": None,
        "status": "FAIL",
        "is_identical": False,
        "timestamp": datetime.utcnow().isoformat(),
        "notes": "",
    }

    if candidate_file_stream is not None:
        # Hashing uploaded candidate stream
        candidate_hash = compute_sha256_stream(candidate_file_stream)
        candidate_file_stream.seek(0, os.SEEK_END)
        candidate_size = candidate_file_stream.tell()
        candidate_file_stream.seek(0)
    else:
        # Check current disk file
        if not baseline_evidence.storage_path or not os.path.exists(baseline_evidence.storage_path):
            comparison["notes"] = "Baseline physical file is not available on disk."
            return comparison
        candidate_hash = compute_sha256(baseline_evidence.storage_path)
        candidate_size = os.path.getsize(baseline_evidence.storage_path)

    comparison["candidate_hash"] = candidate_hash
    comparison["candidate_size"] = candidate_size
    comparison["size_difference"] = candidate_size - baseline_evidence.file_size

    if candidate_hash == baseline_evidence.sha256_hash and candidate_size == baseline_evidence.file_size:
        comparison["status"] = "PASS"
        comparison["is_identical"] = True
        comparison["notes"] = "Files are cryptographically IDENTICAL. SHA-256 and byte counts match 100%."
    else:
        comparison["status"] = "FAIL"
        comparison["is_identical"] = False
        reasons = []
        if candidate_hash != baseline_evidence.sha256_hash:
            reasons.append("SHA-256 digests differ")
        if candidate_size != baseline_evidence.file_size:
            diff = candidate_size - baseline_evidence.file_size
            reasons.append(f"Size difference: {diff:+d} bytes")
        comparison["notes"] = "Files are DIVERGENT. " + ", ".join(reasons) + "."

    return comparison


# ---------------------------------------------------------------------------
# 3. Audit Log Export: JSON & CSV
# ---------------------------------------------------------------------------

def export_audit_log_json(evidence_id: Optional[str] = None) -> str:
    """
    Serializes a complete, tamper-evident audit log in JSON format.
    Can filter for a specific evidence_id or return the full system audit log.
    """
    query_blocks = LedgerBlock.query.filter(LedgerBlock.block_index >= 0)
    query_events = CustodyEvent.query

    if evidence_id:
        query_blocks = query_blocks.filter(LedgerBlock.evidence_id == evidence_id)
        query_events = query_events.filter(CustodyEvent.evidence_id == evidence_id)

    blocks = query_blocks.order_by(LedgerBlock.block_index.asc()).all()
    events = query_events.order_by(CustodyEvent.event_timestamp.asc()).all()

    audit_payload = {
        "platform": "ForensicChain",
        "export_timestamp_utc": datetime.utcnow().isoformat(),
        "scope": f"Evidence: {evidence_id}" if evidence_id else "Full System Audit Trail",
        "cryptographic_ledger": {
            "total_blocks": len(blocks),
            "blocks": [b.to_dict() for b in blocks],
        },
        "custody_events": {
            "total_events": len(events),
            "events": [e.to_dict() for e in events],
        },
    }
    return json.dumps(audit_payload, indent=2)


def export_audit_log_csv(evidence_id: Optional[str] = None) -> str:
    """
    Generates a standard RFC 4180 CSV audit trail of all custody and ledger events.
    """
    output = io.StringIO()
    writer = csv.writer(output)

    # Header
    writer.writerow([
        "record_type",
        "record_id",
        "evidence_id",
        "timestamp_utc",
        "action",
        "performed_by",
        "event_detail",
        "block_hash",
        "previous_hash",
        "tamper_flag",
    ])

    query_blocks = LedgerBlock.query.filter(LedgerBlock.block_index >= 0)
    if evidence_id:
        query_blocks = query_blocks.filter(LedgerBlock.evidence_id == evidence_id)

    blocks = query_blocks.order_by(LedgerBlock.block_index.asc()).all()

    for b in blocks:
        writer.writerow([
            "LEDGER_BLOCK",
            b.block_index,
            b.evidence_id,
            b.timestamp.isoformat(),
            b.action,
            b.performed_by,
            b.event_detail or "",
            b.block_hash,
            b.previous_hash,
            "TAMPERED" if b.is_tampered else "INTACT",
        ])

    return output.getvalue()


# ---------------------------------------------------------------------------
# 4. Forensic Integrity Report Generation (PDF via ReportLab)
# ---------------------------------------------------------------------------

def generate_forensic_pdf_report(evidence: Evidence, integrity_result: Optional[Dict[str, Any]] = None) -> bytes:
    """
    Generates an official, court-ready Digital Forensics Integrity Audit Report (PDF).
    
    Includes:
      - Header with Agency & Forensic Unit details
      - Prominent PASS / FAIL integrity stamp
      - Baseline evidence metadata & SHA-256 anchor
      - Live re-verification findings
      - Chain-of-Custody & Cryptographic Ledger Audit Table
      - Attestation statement & sign-off
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=36,
        bottomMargin=36,
    )

    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=18,
        textColor=colors.HexColor("#0f172a"),
        alignment=1, # Center
    )
    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#475569"),
        alignment=1,
    )
    h2_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "BodyTextCustom",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor("#1e293b"),
    )
    code_style = ParagraphStyle(
        "CodeCustom",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=9,
        textColor=colors.HexColor("#0f172a"),
    )

    story = []

    # 1. Header & Title
    import uuid
    report_uuid = uuid.uuid4().hex[:8].upper()
    unique_report_id = f"RPT-{evidence.evidence_id}-{report_uuid}"

    story.append(Paragraph("FORENSICCHAIN DIGITAL FORENSICS INVESTIGATION", title_style))
    story.append(Paragraph(f"Evidence Integrity Verification &amp; Chain-of-Custody Audit Report &bull; <b>{unique_report_id}</b>", subtitle_style))
    story.append(Spacer(1, 10))

    # 2. Prominent PASS / FAIL Status Banner
    status = integrity_result.get("status", "PASS") if integrity_result else ("PASS" if evidence.status == "verified" else "PENDING")
    
    if status == "PASS":
        banner_bg = colors.HexColor("#15803d") # Strong Green
        status_text = "<b>INTEGRITY VERIFICATION STATUS: PASS</b><br/><font size=7>Cryptographic SHA-256 match confirmed. No unauthorized modifications detected.</font>"
    else:
        banner_bg = colors.HexColor("#b91c1c") # Strong Red
        status_text = "<b>INTEGRITY VERIFICATION STATUS: FAIL</b><br/><font size=7>CRITICAL: SHA-256 hash discrepancy or evidence tampering detected.</font>"

    status_banner_table = Table(
        [[Paragraph(f"<font color='white' size=10>{status_text}</font>", subtitle_style)]],
        colWidths=[532],
    )
    status_banner_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), banner_bg),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(status_banner_table)
    story.append(Spacer(1, 12))

    # 3. Evidence Metadata Table
    story.append(Paragraph("1. EVIDENCE ITEM SPECIFICATIONS", h2_style))
    
    meta_data = [
        [Paragraph("<b>Evidence ID:</b>", body_style), Paragraph(evidence.evidence_id, code_style),
         Paragraph("<b>Case ID:</b>", body_style), Paragraph(evidence.case_id, code_style)],
        [Paragraph("<b>Original Filename:</b>", body_style), Paragraph(evidence.original_filename or evidence.filename, body_style),
         Paragraph("<b>Source Platform:</b>", body_style), Paragraph(evidence.source_platform or "Unknown", body_style)],
        [Paragraph("<b>Original Size:</b>", body_style), Paragraph(evidence.file_size_human(), body_style),
         Paragraph("<b>Upload Time (UTC):</b>", body_style), Paragraph(evidence.upload_timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"), body_style)],
        [Paragraph("<b>Uploaded By:</b>", body_style), Paragraph(evidence.uploaded_by, body_style),
         Paragraph("<b>Current Status:</b>", body_style), Paragraph(f"<b>{evidence.status.upper()}</b>", body_style)],
    ]
    meta_table = Table(meta_data, colWidths=[100, 166, 100, 166])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # 4. Cryptographic Integrity Assessment Table
    story.append(Paragraph("2. CRYPTOGRAPHIC INTEGRITY &amp; COMPARISON ANALYSIS", h2_style))
    
    recorded_h = evidence.sha256_hash
    current_h = integrity_result.get("current_hash", recorded_h) if integrity_result else recorded_h
    is_match_str = "<b>MATCH (PASS)</b>" if recorded_h == current_h else "<font color='red'><b>MISMATCH (FAIL)</b></font>"

    recorded_sz = evidence.file_size
    current_sz = integrity_result.get("current_size", recorded_sz) if integrity_result else recorded_sz
    size_diff = (current_sz - recorded_sz) if current_sz is not None else 0
    size_match_str = "<b>SIZE INTACT (0 bytes diff)</b>" if size_diff == 0 else f"<font color='red'><b>DISCREPANCY ({size_diff:+d} bytes)</b></font>"

    # Ledger integrity check summary
    ledger_verify_res = CryptoLedger.verify_ledger()
    ledger_summary = ledger_verify_res.summary

    crypto_data = [
        [Paragraph("<b>Baseline SHA-256 (Upload):</b>", body_style), Paragraph(recorded_h, code_style)],
        [Paragraph("<b>Live On-Disk SHA-256:</b>", body_style), Paragraph(current_h or "Not Available", code_style)],
        [Paragraph("<b>Hash Comparison Result:</b>", body_style), Paragraph(is_match_str, body_style)],
        [Paragraph("<b>Baseline File Size:</b>", body_style), Paragraph(f"{recorded_sz} bytes ({evidence.file_size_human()})", body_style)],
        [Paragraph("<b>Current File Size on Disk:</b>", body_style), Paragraph(f"{current_sz if current_sz is not None else 'N/A'} bytes &bull; {size_match_str}", body_style)],
        [Paragraph("<b>Ledger Verification Check:</b>", body_style), Paragraph(f"{'PASS - Ledger Verified Intact' if ledger_verify_res.is_valid else 'FAIL - Ledger Inconsistency Detected'} ({ledger_verify_res.passed_blocks}/{ledger_verify_res.total_blocks} blocks valid)", body_style)],
        [Paragraph("<b>Audit Date / Time:</b>", body_style), Paragraph(datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"), body_style)],
    ]
    crypto_table = Table(crypto_data, colWidths=[160, 372])
    crypto_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    story.append(crypto_table)
    story.append(Spacer(1, 8))

    # 4b. Tamper Detection Findings Box
    if is_match_str.find("MISMATCH") != -1 or size_diff != 0 or not ledger_verify_res.is_valid:
        tamper_box_bg = colors.HexColor("#fee2e2")
        tamper_title = "<font color='#991b1b'><b>TAMPER DETECTION FINDINGS: ANOMALIES DETECTED</b></font>"
        tamper_desc = (
            "Cryptographic verification identified discrepancies between the recorded baseline and the live storage state. "
            "Evidence integrity cannot be certified. Custody status has been flagged for judicial inquiry."
        )
    else:
        tamper_box_bg = colors.HexColor("#f0fdf4")
        tamper_title = "<font color='#166534'><b>TAMPER DETECTION FINDINGS: NO EVIDENCE ALTERATION</b></font>"
        tamper_desc = (
            "Deterministic SHA-256 evaluation confirms exact bitwise fidelity with the original acquisition baseline. "
            "No byte insertion, deletion, reordering, or metadata forgery was detected across the custody chain."
        )

    tamper_table = Table([[Paragraph(f"{tamper_title}<br/><font size=7.5>{tamper_desc}</font>", body_style)]], colWidths=[532])
    tamper_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), tamper_box_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(tamper_table)
    story.append(Spacer(1, 8))

    # 5. Chain of Custody & Cryptographic Ledger Audit Table
    story.append(Paragraph("3. CHAIN-OF-CUSTODY &amp; CRYPTOGRAPHIC LEDGER AUDIT TRAIL", h2_style))
    
    blocks = (
        LedgerBlock.query
        .filter(LedgerBlock.evidence_id == evidence.evidence_id, LedgerBlock.block_index >= 0)
        .order_by(LedgerBlock.block_index.asc())
        .all()
    )

    ledger_rows = [
        [
            Paragraph("<b>Block</b>", body_style),
            Paragraph("<b>Action</b>", body_style),
            Paragraph("<b>Actor</b>", body_style),
            Paragraph("<b>Timestamp (UTC)</b>", body_style),
            Paragraph("<b>Sealed Block Hash (SHA-256)</b>", body_style),
        ]
    ]

    for b in blocks:
        ledger_rows.append([
            Paragraph(f"#{b.block_index}", code_style),
            Paragraph(b.action.capitalize(), body_style),
            Paragraph(b.performed_by, body_style),
            Paragraph(b.timestamp.strftime("%Y-%m-%d %H:%M"), body_style),
            Paragraph(f"{b.block_hash[:20]}…", code_style),
        ])

    if len(ledger_rows) == 1:
        ledger_rows.append([
            Paragraph("—", body_style),
            Paragraph("Initial Ingestion", body_style),
            Paragraph(evidence.uploaded_by, body_style),
            Paragraph(evidence.upload_timestamp.strftime("%Y-%m-%d %H:%M"), body_style),
            Paragraph(f"{evidence.sha256_hash[:20]}… (Evidence Anchor)", code_style),
        ])

    ledger_table = Table(ledger_rows, colWidths=[40, 70, 110, 95, 217])
    ledger_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    story.append(ledger_table)
    story.append(Spacer(1, 14))

    # 6. Attestation Sign-off
    story.append(Paragraph("4. FORENSIC ATTESTATION &amp; INVESTIGATOR SIGN-OFF", h2_style))
    attestation_text = (
        "I hereby attest that this digital evidence report reflects the true cryptographic verification state "
        "calculated deterministically from the on-disk evidence sample and hash-linked chain-of-custody ledger. "
        "All calculations adhere strictly to digital forensics integrity standards (ISO/IEC 27037)."
    )
    story.append(Paragraph(attestation_text, body_style))
    story.append(Spacer(1, 16))

    sig_data = [
        [Paragraph("<b>Lead Forensic Examiner:</b>", body_style), Paragraph("___________________________", body_style),
         Paragraph("<b>Date Signed:</b>", body_style), Paragraph(datetime.utcnow().strftime("%Y-%m-%d"), body_style)],
        [Paragraph("<b>Agency / Unit:</b>", body_style), Paragraph("Corporate Insider Threat Unit", body_style),
         Paragraph("<b>Report ID:</b>", body_style), Paragraph(unique_report_id, code_style)],
    ]
    sig_table = Table(sig_data, colWidths=[120, 160, 90, 162])
    sig_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    story.append(sig_table)

    # Build PDF
    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes


# ---------------------------------------------------------------------------
# Phase 7: Advanced Evidence Reliability & Read-Only Preservation
# ---------------------------------------------------------------------------

def make_evidence_read_only(file_path: str) -> bool:
    """
    Sets read-only filesystem attributes on the primary stored evidence file.
    Prevents accidental in-place modification or execution.
    """
    try:
        if not file_path or not os.path.exists(file_path):
            return False
        import stat
        current_mode = os.stat(file_path).st_mode
        # Remove write bits for owner, group, other
        read_only_mode = current_mode & ~stat.S_IWRITE & ~stat.S_IWGRP & ~stat.S_IWOTH
        os.chmod(file_path, read_only_mode)
        return True
    except Exception as e:
        print(f"[EVIDENCE PROTECTION WARNING] Could not set read-only attribute on {file_path}: {e}")
        return False


def get_analysis_working_copy(evidence: Evidence, work_dir: Optional[str] = None) -> str:
    """
    Creates an isolated analysis working copy in instance/working_copies/
    Guarantees that analytical extractions never touch or mutate the original uploaded evidence.
    """
    import shutil
    from pathlib import Path

    if work_dir is None:
        base_dir = Path(__file__).resolve().parent.parent.parent
        work_path = base_dir / "instance" / "working_copies"
    else:
        work_path = Path(work_dir)
    work_path.mkdir(parents=True, exist_ok=True)

    if not evidence.storage_path or not os.path.exists(evidence.storage_path):
        raise FileNotFoundError(f"Original evidence file not found on disk: {evidence.storage_path}")

    ext = Path(evidence.storage_path).suffix
    dest_path = work_path / f"work_{evidence.evidence_id}_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}{ext}"
    shutil.copy2(evidence.storage_path, dest_path)

    # Ensure working copy is writable for analysis parsers
    import stat
    current_mode = os.stat(dest_path).st_mode
    os.chmod(dest_path, current_mode | stat.S_IWRITE)

    return str(dest_path)


def detect_duplicate_evidence(sha256_hash: str, exclude_id: Optional[str] = None) -> list:
    """
    Detects duplicate evidence files in the repository sharing the exact same cryptographic hash.
    """
    query = Evidence.query.filter_by(sha256_hash=sha256_hash)
    if exclude_id:
        query = query.filter(Evidence.evidence_id != exclude_id)
    return query.all()


def verify_evidence_advanced(evidence: Evidence, actor: str = "Forensics Verification Module") -> Dict[str, Any]:
    """
    Phase 7: Comprehensive multi-attribute zero-trust evidence authentication:
      1. Physical file existence
      2. File-size exact match
      3. Live SHA-256 recalculation against registered digest
      4. Acquisition metadata completeness & consistency verification
      5. Duplicate evidence detection
      6. Audit trail & EvidenceVerificationLog persistence

    Possible Statuses:
      - 'VERIFIED'
      - 'MODIFIED'
      - 'MISSING'
      - 'INVALID'
      - 'PENDING_VERIFICATION'
    """
    from app.models.user import EvidenceVerificationLog
    from app.utils.audit import record_audit_event

    rec_size = evidence.file_size
    rec_hash = evidence.sha256_hash
    cur_hash = None
    cur_size = None
    errors = []
    warnings = []

    # 1. Physical existence check
    if not evidence.storage_path or not os.path.exists(evidence.storage_path):
        status = "MISSING"
        errors.append("Physical evidence file missing on disk storage.")
    else:
        try:
            cur_size = os.path.getsize(evidence.storage_path)
            cur_hash = compute_sha256(evidence.storage_path)

            # 2. File size check
            if cur_size != rec_size:
                errors.append(f"File size mismatch: recorded {rec_size} bytes, live on-disk {cur_size} bytes.")

            # 3. Hash check
            if cur_hash.lower() != rec_hash.lower():
                status = "MODIFIED"
                errors.append(f"SHA-256 digest mismatch: recorded {rec_hash[:16]}..., live on-disk {cur_hash[:16]}...")
            elif len(errors) > 0:
                status = "INVALID"
            else:
                status = "VERIFIED"
        except Exception as exc:
            status = "INVALID"
            errors.append(f"Disk read error: {exc}")

    # 4. Acquisition metadata checks
    missing_meta = []
    if not getattr(evidence, "acquisition_method", None):
        missing_meta.append("acquisition_method")
    if not getattr(evidence, "acquisition_tool", None):
        missing_meta.append("acquisition_tool")
    if not getattr(evidence, "acquisition_examiner", None):
        missing_meta.append("acquisition_examiner")
    if not getattr(evidence, "acquisition_timestamp", None):
        missing_meta.append("acquisition_timestamp")

    if missing_meta:
        warnings.append(f"Incomplete acquisition metadata fields: {', '.join(missing_meta)}.")

    # 5. Duplicate detection
    duplicates = detect_duplicate_evidence(rec_hash, exclude_id=evidence.evidence_id)
    if duplicates:
        warnings.append(f"Duplicate evidence detected: identical hash shared with {len(duplicates)} other record(s) ({', '.join(d.evidence_id for d in duplicates)}).")

    # 6. Map to database status
    db_status_map = {
        "VERIFIED": "verified",
        "MODIFIED": "flagged",
        "MISSING": "flagged",
        "INVALID": "flagged",
        "PENDING_VERIFICATION": "pending",
    }
    evidence.status = db_status_map.get(status, "pending")
    evidence.last_accessed = datetime.utcnow()

    # Log to EvidenceVerificationLog
    vlog = EvidenceVerificationLog(
        evidence_id=evidence.evidence_id,
        examiner=actor,
        verification_timestamp=datetime.utcnow(),
        expected_hash=rec_hash,
        calculated_hash=cur_hash or ("0" * 64),
        expected_size=rec_size,
        actual_size=cur_size,
        status="PASS" if status == "VERIFIED" else "FAIL",
        details="; ".join(errors) if errors else "Zero-trust advanced integrity verified.",
    )
    db.session.add(vlog)
    db.session.commit()

    # Record to centralized audit log
    record_audit_event(
        action=f"EVIDENCE_AUTHENTICATION_{status}",
        target_resource=f"evidence:{evidence.evidence_id}",
        result="SUCCESS" if status == "VERIFIED" else "FAILURE",
        metadata={
            "evidence_id": evidence.evidence_id,
            "status": status,
            "hash_match": (cur_hash == rec_hash) if cur_hash else False,
            "size_match": (cur_size == rec_size) if cur_size else False,
            "errors": errors,
            "warnings": warnings,
        },
        user_id=actor,
        resource_type="evidence",
        resource_id=evidence.evidence_id,
    )

    return {
        "evidence_id": evidence.evidence_id,
        "filename": evidence.original_filename or evidence.filename,
        "status": status,
        "is_valid": (status == "VERIFIED"),
        "expected_hash": rec_hash,
        "calculated_hash": cur_hash,
        "expected_size": rec_size,
        "actual_size": cur_size,
        "errors": errors,
        "warnings": warnings,
        "duplicate_count": len(duplicates),
        "verified_at": datetime.utcnow().isoformat(),
        "examiner": actor,
    }
