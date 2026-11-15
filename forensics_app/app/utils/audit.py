"""
app/utils/audit.py - Centralized Forensic Audit Logging & Cryptographic Integration
===================================================================================
Phase 7 — Tamper-Evident Audit Ledger, Hash-Chain Linkage & Zero-Trust Reliability
"""
import hashlib
import json
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from flask import session, request, has_request_context, has_app_context

from app import db
from app.models.user import AuditLog
from app.models.custody import CustodyEvent
from app.blockchain.ledger import CryptoLedger


def record_audit_event(
    action: str,
    target_resource: str,
    result: str = "SUCCESS",
    metadata: Optional[Dict[str, Any]] = None,
    user_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
) -> AuditLog:
    """
    Record an immutable event in the centralized audit log with cryptographic hash-chaining.
    Phase 7: Each event calculates its SHA-256 digest linked to the previous event's hash,
    creating a tamper-evident audit ledger capable of detecting modification, insertion,
    deletion, or reordering of audit records.
    """
    # Resolve user
    if not user_id:
        if has_request_context() and session and session.get("username"):
            user_id = session.get("username")
        else:
            user_id = "SYSTEM"

    # Resolve IP address
    if not ip_address and has_request_context():
        ip_address = request.remote_addr or "127.0.0.1"
    elif not ip_address:
        ip_address = "127.0.0.1"

    # Resolve resource type and resource ID if not provided explicitly
    if not resource_type or not resource_id:
        if ":" in target_resource:
            parts = target_resource.split(":", 1)
            resource_type = resource_type or parts[0]
            resource_id = resource_id or parts[1]
        else:
            resource_type = resource_type or "system"
            resource_id = resource_id or target_resource

    # Generate unique audit event ID
    event_id = f"AUD-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"

    metadata_str = None
    if metadata is not None:
        try:
            metadata_str = json.dumps(metadata, default=str)
        except Exception:
            metadata_str = str(metadata)

    # Cryptographic Hash Linkage: retrieve previous event's hash
    previous_hash = "0" * 64
    if has_app_context():
        try:
            last_entry = AuditLog.query.order_by(AuditLog.id.desc()).first()
            if last_entry and last_entry.current_hash:
                previous_hash = last_entry.current_hash
        except Exception as e:
            # Table may not be ready or empty
            previous_hash = "0" * 64

    audit_entry = AuditLog(
        event_id=event_id,
        user_id=user_id,
        action=action,
        target_resource=target_resource,
        timestamp=datetime.utcnow(),
        result=result.upper(),
        metadata_json=metadata_str,
        ip_address=ip_address,
        previous_hash=previous_hash,
        resource_type=resource_type,
        resource_id=resource_id,
    )

    # Compute deterministic SHA-256 hash over canonical representation
    audit_entry.current_hash = audit_entry.compute_hash()

    if not has_app_context():
        return audit_entry

    try:
        db.session.add(audit_entry)
        db.session.commit()
    except Exception as e:
        try:
            db.session.rollback()
        except Exception:
            pass
        print(f"[AUDIT ERROR] Failed to record audit log: {e}")

    return audit_entry


def verify_audit_ledger() -> Dict[str, Any]:
    """
    Verifies the cryptographic integrity of the entire audit log hash chain.
    Detects:
      1. Modified records (current_hash != recomputed canonical hash)
      2. Broken chain links / deleted / inserted records (previous_hash != predecessor's current_hash)
      3. Reordered records

    Returns:
      Verification summary dictionary.
    """
    records = AuditLog.query.order_by(AuditLog.id.asc()).all()
    total_records = len(records)

    if total_records == 0:
        return {
            "is_valid": True,
            "total_events": 0,
            "verified_events": 0,
            "tampered_events": 0,
            "errors": [],
            "chain_status": "SECURE",
            "verified_at_utc": datetime.utcnow().isoformat(),
            "tip_hash": "0" * 64,
            "disclaimer": (
                "Tamper-evidence guarantee holds provided the underlying persistence store "
                "or hash-baseline has not been globally rewritten."
            ),
        }

    errors: List[Dict[str, Any]] = []
    tampered_ids: List[str] = []
    expected_previous_hash = "0" * 64

    for idx, entry in enumerate(records):
        entry_errors = []

        # 1. Recompute canonical hash
        recomputed_hash = entry.compute_hash()
        if recomputed_hash != entry.current_hash:
            err = {
                "event_id": entry.event_id,
                "error_type": "HASH_MISMATCH",
                "detail": (
                    f"Audit event '{entry.event_id}' has been modified. "
                    f"Stored: {entry.current_hash[:16]}..., Recomputed: {recomputed_hash[:16]}..."
                ),
                "record_index": idx,
            }
            entry_errors.append(err)
            tampered_ids.append(entry.event_id)

        # 2. Check hash-chain linkage to predecessor
        if idx == 0:
            # Baseline entry: previous_hash must be sentinel or known baseline
            if entry.previous_hash != "0" * 64 and not entry.previous_hash.startswith("BASELINE"):
                err = {
                    "event_id": entry.event_id,
                    "error_type": "GENESIS_LINK_BROKEN",
                    "detail": f"Initial audit record previous_hash is not expected sentinel: {entry.previous_hash[:16]}...",
                    "record_index": idx,
                }
                entry_errors.append(err)
                tampered_ids.append(entry.event_id)
        else:
            if entry.previous_hash != expected_previous_hash:
                err = {
                    "event_id": entry.event_id,
                    "error_type": "BROKEN_CHAIN_LINK",
                    "detail": (
                        f"Audit event '{entry.event_id}' has invalid link. "
                        f"Expected previous: {expected_previous_hash[:16]}..., Found: {entry.previous_hash[:16]}... "
                        "(Record may have been inserted, deleted, or reordered)"
                    ),
                    "record_index": idx,
                }
                entry_errors.append(err)
                tampered_ids.append(entry.event_id)

        if entry_errors:
            errors.extend(entry_errors)

        # The expected previous hash for the NEXT record is this record's STORED hash
        expected_previous_hash = entry.current_hash

    is_valid = (len(errors) == 0)
    tip_hash = records[-1].current_hash if records else ("0" * 64)

    return {
        "is_valid": is_valid,
        "total_events": total_records,
        "verified_events": total_records - len(set(tampered_ids)),
        "tampered_events": len(set(tampered_ids)),
        "tampered_ids": list(set(tampered_ids)),
        "errors": errors,
        "chain_status": "SECURE" if is_valid else "COMPROMISED",
        "verified_at_utc": datetime.utcnow().isoformat(),
        "tip_hash": tip_hash,
        "disclaimer": (
            "Cryptographic hash chaining provides tamper-evidence for sequential log records. "
            "It alerts investigators to unauthorized modifications, record deletions, or injections."
        ),
    }


def export_audit_verification_report() -> Dict[str, Any]:
    """
    Generates a structured audit ledger verification report for administrative and compliance review.
    """
    verification = verify_audit_ledger()
    return {
        "report_title": "ForensicChain Audit Ledger Integrity Verification Report",
        "generated_at_utc": datetime.utcnow().isoformat(),
        "verification_result": verification,
        "chain_algorithm": "SHA-256 Canonical JSON Hash-Chaining",
        "compliance_note": "Tamper-evident audit trail conforming to ISO/IEC 27037 digital evidence handling standards.",
    }


def log_and_chain(
    evidence_id: str,
    action: str,
    performed_by: str,
    detail: str,
    metadata: Optional[Dict[str, Any]] = None,
    timestamp: Optional[datetime] = None,
):
    """
    Appends synchronized records across all 3 custody and tracking layers:
      1. CustodyEvent in database
      2. LedgerBlock sealed in cryptographic blockchain ledger
      3. Centralized AuditLog with cryptographic hash-chaining
    """
    ts = timestamp or datetime.utcnow()

    # 1. Cryptographic ledger block
    ledger_block = CryptoLedger.append_block(
        evidence_id=evidence_id,
        action=action,
        performed_by=performed_by,
        event_detail=detail,
        timestamp=ts,
    )

    # 2. CustodyEvent record
    custody_event = CustodyEvent(
        evidence_id=evidence_id,
        action=action,
        performed_by=performed_by,
        event_detail=detail,
        event_timestamp=ts,
        previous_event_hash=ledger_block.previous_hash,
        event_hash=ledger_block.block_hash,
    )
    db.session.add(custody_event)
    db.session.commit()

    # Link custody event to ledger block
    ledger_block.custody_event_id = custody_event.id
    db.session.commit()

    # 3. Centralized Audit Log
    meta = metadata or {}
    meta.update({
        "block_index": ledger_block.block_index,
        "block_hash": ledger_block.block_hash,
        "detail": detail,
    })
    audit_entry = record_audit_event(
        action=f"EVIDENCE_{action.upper()}",
        target_resource=f"evidence:{evidence_id}",
        result="SUCCESS",
        metadata=meta,
        user_id=performed_by,
        resource_type="evidence",
        resource_id=evidence_id,
    )

    return custody_event, ledger_block, audit_entry
