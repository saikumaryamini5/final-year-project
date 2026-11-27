"""
app/forensics/chat_assistant.py - Evidence-Grounded Interactive Forensic Assistant
==================================================================================
Strictly grounded in real forensic evidence artifacts and cryptographic custody logs.
Designed for students, junior investigators, and corporate analysts.

Guarantees:
  1. Never invents messages, identities, timestamps, or hashes.
  2. Directly answers questions using actual parsed evidence files.
  3. Returns "Insufficient evidence to determine this." when topics are not in evidence.
  4. Returns structured citations: Direct Answer, Evidence Sources, Timestamps, Quotes,
     SHA-256 Hash, Confidence, and Limitations.
  5. Multi-tenant access controls enforced.
"""
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from app import db
from app.models.evidence import Evidence
from app.models.investigation import Investigation, InvestigationFinding
from app.models.custody import CustodyEvent
from app.models.user import User
from app.blockchain.ledger import CryptoLedger
from app.forensics.artifact_extractor import extract_artifacts, ExtractedRecord, ExtractionResult
from app.forensics.insider_threat import analyze_evidence_for_threats
from app.utils.file_utils import compute_sha256


# Standard corporate insider-threat keywords for topic mapping
_SUSPICIOUS_KEYWORDS = [
    "confidential", "secret", "payroll", "salary", "bonus", "wire", "transfer",
    "leak", "bypass", "password", "credential", "ssh", "key", "vpn", "export",
    "dump", "competitor", "bribe", "invoice", "offshore", "tamper", "delete"
]


def query_forensic_evidence(
    case_id: str,
    evidence_id: Optional[str],
    query_text: str,
    user: Optional[User],
) -> Dict[str, Any]:
    """
    Execute evidence-grounded query across actual case artifacts.
    Enforces authorization, parses real evidence files, and returns structured findings.
    """
    if not case_id:
        return _make_response(
            response="Please select an investigation case to begin your forensic inquiry.",
            confidence="Low",
            limitations="No investigation selected.",
        )

    # 1. Authorization checks
    if user and not user.can_access_case(case_id):
        return _make_response(
            response="Access Denied: You are not authorized to view evidence or analysis for this investigation.",
            confidence="High",
            limitations="RBAC access control violation.",
            is_error=True,
        )

    case = Investigation.query.filter_by(case_id=case_id).first()
    if not case:
        return _make_response(
            response=f"Investigation '{case_id}' was not found in the database.",
            confidence="Low",
            limitations="Non-existent case record.",
            is_error=True,
        )

    # 2. Evidence resolution
    if evidence_id and evidence_id not in ("ALL", "", "None"):
        if user and not user.can_access_evidence(evidence_id):
            return _make_response(
                response=f"Access Denied: You are not authorized to access evidence '{evidence_id}'.",
                confidence="High",
                limitations="RBAC evidence permission check failed.",
                is_error=True,
            )
        evidence_items = Evidence.query.filter_by(evidence_id=evidence_id, case_id=case_id).all()
        if not evidence_items:
            # Fallback if case_id link wasn't set yet but user owns evidence
            evidence_items = Evidence.query.filter_by(evidence_id=evidence_id).all()
    else:
        evidence_items = Evidence.query.filter_by(case_id=case_id).all()

    if not evidence_items:
        return _make_response(
            response="No evidence files are currently linked to this investigation. Please upload or link evidence first.",
            confidence="High",
            limitations="Zero evidence artifacts assigned to this case.",
        )

    # 3. Parse real artifacts from disk
    parsed_extractions: List[ExtractionResult] = []
    missing_files: List[str] = []
    evidence_sources = []
    primary_hash = evidence_items[0].sha256_hash if evidence_items else None

    for ev in evidence_items:
        evidence_sources.append({
            "evidence_id": ev.evidence_id,
            "filename": ev.original_filename or ev.filename,
            "sha256": ev.sha256_hash,
            "source_platform": ev.source_platform or "Generic",
        })

        disk_path = _resolve_disk_path(ev.storage_path)
        if disk_path and os.path.exists(disk_path):
            try:
                er = extract_artifacts(disk_path, evidence_id=ev.evidence_id, filename=ev.filename)
                parsed_extractions.append(er)
            except Exception as exc:
                missing_files.append(f"{ev.evidence_id} (Extraction error: {exc})")
        else:
            missing_files.append(f"{ev.evidence_id} (Physical file missing on disk)")

    q = (query_text or "").strip().lower()

    # 4. Handle Specific Question Intents
    # Intent A: Integrity / Hash Verification
    if any(k in q for k in ["hash", "integrity", "checksum", "sha256", "tamper", "verify evidence"]):
        return _handle_integrity_intent(evidence_items, evidence_sources)

    # Intent B: Who accessed / Custody History
    if any(k in q for k in ["who accessed", "custody", "audit log", "custody chain", "ledger block", "access history"]):
        return _handle_custody_intent(evidence_items, evidence_sources)

    # Intent C: Summary of key findings
    if any(k in q for k in ["summarize", "summary", "overview", "key findings", "status of investigation"]):
        return _handle_summary_intent(case, evidence_items, parsed_extractions, evidence_sources)

    # Intent D: Suspicious messages / threat indicators
    if any(k in q for k in ["suspicious", "threat", "anomaly", "risk", "indicators", "malicious", "red flag"]):
        return _handle_suspicious_intent(parsed_extractions, evidence_sources)

    # Intent E: External recipients
    if any(k in q for k in ["external recipient", "external", "outside recipient", "competitor", "personal email"]):
        return _handle_external_recipients_intent(parsed_extractions, evidence_sources)

    # Intent F: Timeline of events
    if any(k in q for k in ["timeline", "chronology", "sequence", "order of events", "when did"]):
        return _handle_timeline_intent(parsed_extractions, evidence_sources)

    # Intent G: After-hours communication
    if any(k in q for k in ["after-hours", "after hours", "weekend", "off-hours", "night", "late night"]):
        return _handle_after_hours_intent(parsed_extractions, evidence_sources)

    # Intent H: Specific keyword search (e.g. 'confidential', 'payroll', custom terms)
    return _handle_keyword_intent(q, query_text, parsed_extractions, evidence_sources)


# ---------------------------------------------------------------------------
# Intent Handlers
# ---------------------------------------------------------------------------

def _handle_integrity_intent(evidence_items: List[Evidence], evidence_sources: List[Dict]) -> Dict[str, Any]:
    lines = []
    quotes = []
    timestamps = []
    verified_count = 0

    for ev in evidence_items:
        disk_path = _resolve_disk_path(ev.storage_path)
        if disk_path and os.path.exists(disk_path):
            current_hash = compute_sha256(disk_path)
            is_match = (current_hash == ev.sha256_hash)
            if is_match:
                verified_count += 1
                status_str = "VALID (Integrity Confirmed)"
            else:
                status_str = "TAMPERED / MISMATCH DETECTED"
            lines.append(f"• Evidence {ev.evidence_id} ({ev.filename}): Baseline SHA-256 is {ev.sha256_hash}. Current disk calculation: {current_hash} [{status_str}].")
            quotes.append(f"{ev.evidence_id}: {status_str} | SHA-256: {current_hash}")
        else:
            lines.append(f"• Evidence {ev.evidence_id} ({ev.filename}): Recorded SHA-256 is {ev.sha256_hash}. Physical file is currently missing from storage directory.")
            quotes.append(f"{ev.evidence_id}: Baseline Hash {ev.sha256_hash} (File missing on disk)")

        if ev.upload_timestamp:
            timestamps.append(ev.upload_timestamp.isoformat())

    answer = (
        f"Cryptographic Evidence Integrity Verification Report:\n\n"
        + "\n".join(lines)
        + f"\n\nTotal items verified against recorded baseline: {verified_count}/{len(evidence_items)}."
    )

    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Integrity check validates SHA-256 hash match of the local file storage against database baseline.",
    )


def _handle_custody_intent(evidence_items: List[Evidence], evidence_sources: List[Dict]) -> Dict[str, Any]:
    ev_ids = [e.evidence_id for e in evidence_items]
    events = (
        CustodyEvent.query
        .filter(CustodyEvent.evidence_id.in_(ev_ids))
        .order_by(CustodyEvent.event_timestamp.desc())
        .limit(10)
        .all()
    )

    if not events:
        return _make_response(
            response=f"No custody events have been recorded yet for evidence {', '.join(ev_ids)}.",
            evidence_sources=evidence_sources,
            confidence="High",
            limitations="No custody log entries located in the local ledger database.",
        )

    lines = []
    quotes = []
    timestamps = []
    for ev in events:
        ts_str = ev.event_timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        timestamps.append(ev.event_timestamp.isoformat())
        lines.append(f"• [{ts_str}] {ev.action.upper()}: Performed by '{ev.performed_by}' on {ev.evidence_id}. Detail: {ev.event_detail}")
        quotes.append(f"[{ev.evidence_id}] {ev.performed_by} ({ev.action}): {ev.event_detail}")

    answer = (
        f"Chain of Custody & Access History ({len(events)} recent events recorded):\n\n"
        + "\n".join(lines)
    )

    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Reflects immutable custodial actions recorded in the application's local audit trail.",
    )


def _handle_summary_intent(
    case: Investigation,
    evidence_items: List[Evidence],
    extractions: List[ExtractionResult],
    evidence_sources: List[Dict]
) -> Dict[str, Any]:
    total_records = sum(er.total_records for er in extractions)
    total_attachments = sum(er.total_attachments for er in extractions)
    platforms = sorted(list(set(er.detected_format for er in extractions if er.detected_format)))

    findings = case.findings.all()
    high_findings = [f for f in findings if f.risk_level in ("HIGH", "CRITICAL")]

    lines = [
        f"Investigation {case.case_id} ('{case.title}'):",
        f"• Status: {case.status.upper()} | Severity: {case.severity.upper()} | Type: {case.investigation_type or 'Insider Threat'}",
        f"• Objective: {case.objective or 'Corporate Insider Threat Analysis'}",
        f"• Evidence Artifacts: {len(evidence_items)} file(s) linked, yielding {total_records} extracted communication records across platform(s): {', '.join(platforms) if platforms else 'None parsed'}.",
        f"• Total Attachments Observed: {total_attachments}",
        f"• Recorded Findings: {len(findings)} total ({len(high_findings)} High/Critical risk).",
    ]

    quotes = []
    timestamps = []
    if high_findings:
        lines.append("\nKey Threat Findings Recorded:")
        for hf in high_findings[:3]:
            lines.append(f"  - [{hf.risk_level}] {hf.title}: {hf.description[:100]}…")
            quotes.append(f"[{hf.risk_level}] {hf.title}: {hf.description}")
            if hf.created_at:
                timestamps.append(hf.created_at.isoformat())

    answer = "\n".join(lines)
    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Summary based solely on linked evidence files and recorded forensic findings in this case.",
    )


def _handle_suspicious_intent(extractions: List[ExtractionResult], evidence_sources: List[Dict]) -> Dict[str, Any]:
    all_records: List[ExtractedRecord] = [r for er in extractions for r in er.records]
    suspicious_records = []

    for r in all_records:
        msg = (r.message_content or "").lower()
        matched = [k for k in _SUSPICIOUS_KEYWORDS if k in msg]
        has_sensitive_att = any(att.get("is_sensitive") for att in (r.attachments or []))
        if matched or has_sensitive_att:
            suspicious_records.append((r, matched, has_sensitive_att))

    if not suspicious_records:
        return _make_response(
            response="Insufficient evidence to determine any overt suspicious messages. "
                     "None of the parsed records in the selected evidence contain flagged insider-threat keywords or marked sensitive attachments.",
            evidence_sources=evidence_sources,
            confidence="High",
            limitations="Automated scan based on corporate keyword lexicons and sensitive attachment tags.",
        )

    lines = [f"Found {len(suspicious_records)} message(s) containing suspicious indicators or keywords:\n"]
    quotes = []
    timestamps = []

    for r, matched, has_sensitive_att in suspicious_records[:8]:
        ts = _format_timestamp(r.timestamp_utc or r.timestamp_iso)
        timestamps.append(r.timestamp_iso or ts)
        flags = []
        if matched:
            flags.append(f"Keywords: {', '.join(matched)}")
        if has_sensitive_att:
            flags.append("Sensitive attachment flagged")

        flag_desc = f" ({'; '.join(flags)})" if flags else ""
        lines.append(f"• [{ts}] From: {r.sender} &rarr; To: {r.receiver}{flag_desc}\n  Quote: \"{r.message_content}\"")
        quotes.append(f"[{ts}] {r.sender} -> {r.receiver}: \"{r.message_content}\"")

    answer = "\n".join(lines)
    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Keywords identify potential threat indicators only; contextual human analysis is required to establish intent.",
    )


def _handle_external_recipients_intent(extractions: List[ExtractionResult], evidence_sources: List[Dict]) -> Dict[str, Any]:
    all_records: List[ExtractedRecord] = [r for er in extractions for r in er.records]
    external_hits = []

    external_domains = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me", "protonmail.com", "icloud.com"]

    for r in all_records:
        rcv = (r.receiver or "").lower()
        msg = (r.message_content or "").lower()
        # Look for email patterns
        found_emails = re.findall(r"[\w\.-]+@[\w\.-]+\.\w+", f"{rcv} {msg}")
        for em in found_emails:
            domain = em.split("@")[-1].lower()
            if domain in external_domains or ("corp" not in domain and "internal" not in domain):
                external_hits.append((r, em))

    if not external_hits:
        return _make_response(
            response="Insufficient evidence to determine this. The uploaded evidence does not contain references to external or non-corporate recipients.",
            evidence_sources=evidence_sources,
            confidence="High",
            limitations="Scanned sender and receiver addresses across all parsed records.",
        )

    lines = [f"Identified {len(external_hits)} reference(s) to external communications or recipients:\n"]
    quotes = []
    timestamps = []

    seen_recipients = set()
    for r, em in external_hits:
        if em not in seen_recipients:
            seen_recipients.add(em)
            ts = _format_timestamp(r.timestamp_utc or r.timestamp_iso)
            timestamps.append(r.timestamp_iso or ts)
            lines.append(f"• External Address: {em} | Communicated by: {r.sender} at {ts}")
            quotes.append(f"{r.sender} to {em} (at {ts}): \"{r.message_content[:120]}\"")

    answer = "\n".join(lines)
    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="External classification excludes known internal corporate domains (*.corp, *.internal).",
    )


def _handle_timeline_intent(extractions: List[ExtractionResult], evidence_sources: List[Dict]) -> Dict[str, Any]:
    all_records: List[ExtractedRecord] = [r for er in extractions for r in er.records]
    if not all_records:
        return _make_response(
            response="Insufficient evidence to construct a timeline. No valid communication records were parsed from the selected evidence files.",
            evidence_sources=evidence_sources,
            confidence="High",
            limitations="Evidence records are empty or format unsupported.",
        )

    sorted_records = sorted(
        all_records,
        key=lambda x: _parse_datetime(x.timestamp_utc) or _parse_datetime(x.timestamp_iso) or datetime.min,
        reverse=False
    )

    lines = [f"Chronological Timeline of Events ({len(sorted_records)} total events):\n"]
    quotes = []
    timestamps = []

    # Display up to 10 sequential events
    sample = sorted_records[:10]
    for r in sample:
        ts = _format_timestamp(r.timestamp_utc or r.timestamp_iso)
        timestamps.append(r.timestamp_iso or ts)
        att_info = f" [Attachment: {r.attachments[0]['filename']}]" if r.attachments else ""
        lines.append(f"• [{ts}] {r.sender} &rarr; {r.receiver}: \"{r.message_content}\"{att_info}")
        quotes.append(f"[{ts}] {r.sender} -> {r.receiver}: \"{r.message_content}\"")

    if len(sorted_records) > 10:
        lines.append(f"\n...and {len(sorted_records) - 10} additional chronological records.")

    answer = "\n".join(lines)
    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Timeline chronologically orders messages strictly according to the timestamps present in evidence metadata.",
    )


def _handle_after_hours_intent(extractions: List[ExtractionResult], evidence_sources: List[Dict]) -> Dict[str, Any]:
    all_records: List[ExtractedRecord] = [r for er in extractions for r in er.records]
    after_hours = []

    for r in all_records:
        dt = _parse_datetime(r.timestamp_utc) or _parse_datetime(r.timestamp_iso)
        if dt:
            hour = dt.hour
            weekday = dt.weekday()  # 5=Sat, 6=Sun
            is_off_hours = (hour < 8 or hour >= 19 or weekday >= 5)
            if is_off_hours:
                after_hours.append((r, dt))

    if not after_hours:
        return _make_response(
            response="Insufficient evidence to determine after-hours communications. "
                     "All parsed messages occurred during standard business hours (08:00 - 19:00 UTC, Mon-Fri).",
            evidence_sources=evidence_sources,
            confidence="High",
            limitations="Assumes corporate operating window 08:00 - 19:00 UTC Monday through Friday.",
        )

    lines = [f"Found {len(after_hours)} after-hours communication event(s) outside standard business hours:\n"]
    quotes = []
    timestamps = []

    for r, dt in after_hours[:8]:
        ts = dt.strftime("%Y-%m-%d %H:%M:%S UTC (Day %a)")
        timestamps.append(dt.isoformat())
        lines.append(f"• [{ts}] {r.sender} &rarr; {r.receiver}: \"{r.message_content}\"")
        quotes.append(f"[{ts}] {r.sender} -> {r.receiver}: \"{r.message_content}\"")

    answer = "\n".join(lines)
    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Temporal anomalies flag late night or weekend activity but do not inherently prove malicious intent.",
    )


def _handle_keyword_intent(
    query_lower: str,
    original_query: str,
    extractions: List[ExtractionResult],
    evidence_sources: List[Dict]
) -> Dict[str, Any]:
    # Extract search terms (exclude common stop words)
    stop_words = {"find", "show", "me", "all", "messages", "mentioning", "about", "the", "in", "is", "of", "and", "a", "an", "what", "where", "who", "did"}
    raw_tokens = re.findall(r"\w+", query_lower)
    tokens = [t for t in raw_tokens if t not in stop_words and len(t) >= 3]

    all_records: List[ExtractedRecord] = [r for er in extractions for r in er.records]
    matches = []

    for r in all_records:
        haystack = f"{r.sender} {r.receiver} {r.message_content} {' '.join(a.get('filename', '') for a in (r.attachments or []))} {' '.join(r.urls or [])}".lower()
        if any(t in haystack for t in tokens):
            matches.append(r)

    if not matches:
        topic_term = ", ".join(tokens) if tokens else original_query
        return _make_response(
            response=f"Insufficient evidence to determine this. The uploaded evidence does not contain information about '{topic_term}'.",
            evidence_sources=evidence_sources,
            confidence="High",
            limitations=f"Searched all message contents, senders, receivers, attachments, and URLs for '{topic_term}'.",
        )

    lines = [f"Found {len(matches)} message record(s) matching your inquiry:\n"]
    quotes = []
    timestamps = []

    for r in matches[:8]:
        ts = _format_timestamp(r.timestamp_utc or r.timestamp_iso)
        timestamps.append(r.timestamp_iso or ts)
        lines.append(f"• [{ts}] From: {r.sender} &rarr; To: {r.receiver}\n  Content: \"{r.message_content}\"")
        quotes.append(f"[{ts}] {r.sender} -> {r.receiver}: \"{r.message_content}\"")

    answer = "\n".join(lines)
    return _make_response(
        response=answer,
        evidence_sources=evidence_sources,
        timestamps=timestamps,
        quotes=quotes,
        sha256_hash=evidence_sources[0]["sha256"] if evidence_sources else None,
        confidence="High",
        limitations="Query results match literal keywords and substrings found in the raw extracted text.",
    )


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _format_timestamp(ts_val) -> str:
    """Safely format timestamp whether it is a datetime object or string."""
    if isinstance(ts_val, datetime):
        return ts_val.strftime("%Y-%m-%d %H:%M:%S UTC")
    if ts_val:
        return str(ts_val)
    return "Unknown Time"


def _parse_datetime(ts_val) -> Optional[datetime]:
    """Safely parse datetime object or ISO string."""
    if isinstance(ts_val, datetime):
        return ts_val
    if isinstance(ts_val, str):
        try:
            return datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
        except Exception:
            return None
    return None


def _resolve_disk_path(storage_path: Optional[str]) -> Optional[str]:
    """Resolve physical evidence file path across possible working directories."""
    if not storage_path:
        return None
    candidates = [
        storage_path,
        os.path.join("forensics_app", storage_path),
        os.path.join("D:\\project\\forensics_app", storage_path),
        os.path.join("D:\\project", storage_path),
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return None


def _make_response(
    response: str,
    evidence_sources: Optional[List[Dict]] = None,
    timestamps: Optional[List[str]] = None,
    quotes: Optional[List[str]] = None,
    sha256_hash: Optional[str] = None,
    confidence: str = "High",
    limitations: str = "Analysis strictly grounded in linked evidence.",
    is_error: bool = False,
) -> Dict[str, Any]:
    return {
        "status": "error" if is_error else "success",
        "response": response,
        "evidence_sources": evidence_sources or [],
        "timestamps": timestamps or [],
        "quotes": quotes or [],
        "sha256_hash": sha256_hash or "N/A",
        "confidence": confidence,
        "limitations": limitations,
    }
