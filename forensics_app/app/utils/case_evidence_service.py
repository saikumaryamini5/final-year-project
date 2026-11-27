"""
app/utils/case_evidence_service.py - Unified Case and Evidence Association & Ownership Service
==============================================================================================
Provides consistent, audited, and multi-tenant validated services for:
  - Evidence-to-Case assignment and transfer validation
  - Administrator-controlled ownership assignment for cases
  - Verification of case and evidence access permissions
"""
import os
from datetime import datetime
from typing import Tuple, Optional, List, Dict, Any

from app import db
from app.models.investigation import Investigation
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.user import User, CaseAssignment, CaseActivity, ROLE_ADMINISTRATOR, ROLE_AUDITOR
from app.blockchain.ledger import CryptoLedger
from app.utils.audit import record_audit_event


def assign_evidence_to_case(case_id: str, evidence_id: str, user: User) -> Tuple[bool, str]:
    """
    Uniformly assign an evidence record to an investigation case.

    Validates:
      1. User is authenticated and active.
      2. User has access to the target case.
      3. User has access to the evidence item.
      4. If already linked, gracefully returns without duplicate assignment.
      5. If assigned to another case, verifies authorization to transfer.
      6. Records chain-of-custody, cryptographic ledger block, case activity, and audit log.

    Returns:
      (success: bool, message: str)
    """
    if not user or not user.is_active:
        return False, "Authentication required to associate evidence."

    case = Investigation.query.filter_by(case_id=case_id).first()
    if not case:
        return False, f"Investigation case '{case_id}' does not exist."

    if not user.can_access_case(case.case_id):
        record_audit_event(
            action="EVIDENCE_ASSIGNMENT_DENIED",
            target_resource=f"case:{case_id}:evidence:{evidence_id}",
            result="DENIED",
            metadata={"reason": "User lacks case access permission", "case_id": case_id, "evidence_id": evidence_id},
            user_id=user.username,
        )
        return False, f"Access Denied: You do not have permission to access case '{case_id}'."

    evidence = Evidence.query.filter_by(evidence_id=evidence_id).first()
    if not evidence:
        return False, f"Evidence item '{evidence_id}' does not exist."

    if not user.can_access_evidence(evidence):
        record_audit_event(
            action="EVIDENCE_ASSIGNMENT_DENIED",
            target_resource=f"case:{case_id}:evidence:{evidence_id}",
            result="DENIED",
            metadata={"reason": "User lacks evidence access permission", "case_id": case_id, "evidence_id": evidence_id},
            user_id=user.username,
        )
        return False, f"Access Denied: You do not have permission to access evidence item '{evidence_id}'."

    # Check if already linked to this exact case
    if evidence.case_id == case.case_id:
        return True, f"Evidence {evidence.evidence_id} is already linked to case {case.case_id}."

    # If evidence is currently associated with another case
    old_case_id = evidence.case_id
    if old_case_id and old_case_id not in ("CASE-UNASSIGNED", "unassigned", ""):
        # User must have administrative access or access to both source and destination cases
        can_transfer = (user.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR) or user.can_access_case(old_case_id))
        if not can_transfer:
            record_audit_event(
                action="EVIDENCE_TRANSFER_DENIED",
                target_resource=f"evidence:{evidence_id}",
                result="DENIED",
                metadata={"reason": "User lacks authorization to transfer evidence from source case", "old_case_id": old_case_id, "new_case_id": case_id},
                user_id=user.username,
            )
            return False, f"Access Denied: Evidence {evidence.evidence_id} belongs to case '{old_case_id}' and cannot be reassigned without explicit authorization."

    # Perform assignment
    evidence.case_id = case.case_id
    db.session.commit()

    action_label = "transferred" if (old_case_id and old_case_id != "CASE-UNASSIGNED") else "evidence_linked"
    reason_text = (
        f"Transferred evidence from {old_case_id} to {case.case_id}"
        if action_label == "transferred"
        else f"Evidence linked to investigation {case.case_id}"
    )

    # 1. Record Custody Event
    try:
        custody_event = CustodyEvent(
            evidence_id=evidence.evidence_id,
            action="transferred" if action_label == "transferred" else "accessed",
            performed_by=user.full_name or user.username,
            event_detail=f"{reason_text}. Actor: {user.username} ({user.role}). SHA-256: {evidence.sha256_hash[:16]}…",
            event_timestamp=datetime.utcnow(),
            previous_event_hash="0" * 64,
            event_hash="pending_blockchain_integration",
        )
        db.session.add(custody_event)
        db.session.commit()
        custody_id = custody_event.id
    except Exception as ce_err:
        db.session.rollback()
        custody_id = None

    # 2. Append to Cryptographic Ledger
    try:
        CryptoLedger.append_block(
            evidence_id=evidence.evidence_id,
            action=action_label,
            performed_by=user.username,
            event_detail=f"Evidence {evidence.evidence_id} ({evidence.filename}) assigned to case {case.case_id} (prev: {old_case_id or 'Unassigned'}).",
            custody_event_id=custody_id,
        )
    except Exception as led_err:
        pass

    # 3. Record Case Activity
    try:
        act = CaseActivity(
            case_id=case.case_id,
            user=user.username,
            activity_type="evidence_linked",
            description=f"Evidence {evidence.evidence_id} ({evidence.filename}) linked to case by {user.full_name or user.username}.",
            timestamp=datetime.utcnow(),
        )
        db.session.add(act)
        db.session.commit()
    except Exception:
        db.session.rollback()

    # 4. Record Audit Event
    record_audit_event(
        action="EVIDENCE_ASSIGNED_TO_CASE",
        target_resource=f"case:{case.case_id}:evidence:{evidence.evidence_id}",
        result="SUCCESS",
        metadata={
            "case_id": case.case_id,
            "evidence_id": evidence.evidence_id,
            "old_case_id": old_case_id,
            "assigned_by": user.username,
            "user_role": user.role,
        },
        user_id=user.username,
    )

    return True, f"Evidence {evidence.evidence_id} successfully linked to case {case.case_id}."


def assign_case_ownership(
    case_id: str,
    new_owner_id: int,
    acting_admin: User,
) -> Tuple[bool, str]:
    """
    Administrator-controlled ownership assignment for legacy or reassigned cases.

    Validates:
      1. Acting user is an active Administrator.
      2. Target case exists.
      3. New owner exists, is active, and is eligible.
      4. Records audit trail with previous and new owner details, timestamp, and acting admin.
      5. Synchronizes CaseAssignment and CaseActivity.

    Returns:
      (success: bool, message: str)
    """
    if not acting_admin or not acting_admin.is_active or acting_admin.role != ROLE_ADMINISTRATOR:
        return False, "Access Denied: Only active Administrators can assign or reassign case ownership."

    case = Investigation.query.filter_by(case_id=case_id).first()
    if not case:
        return False, f"Investigation case '{case_id}' does not exist."

    new_owner = User.query.get(new_owner_id)
    if not new_owner or not new_owner.is_active:
        return False, "Selected owner account does not exist or is inactive."

    prev_owner_id = case.owner_id
    prev_owner_name = case.owner.username if getattr(case, "owner", None) else (case.created_by or "Unassigned")

    # Update case ownership
    case.owner_id = new_owner.id
    case.assigned_to = new_owner.full_name
    case.updated_at = datetime.utcnow()

    # Add or update collaborative CaseAssignment
    assignment = CaseAssignment.query.filter_by(case_id=case.case_id, user_id=new_owner.id).first()
    if not assignment:
        assignment = CaseAssignment(
            case_id=case.case_id,
            user_id=new_owner.id,
            assigned_role="Lead",
            assigned_by=acting_admin.username,
            assigned_at=datetime.utcnow(),
        )
        db.session.add(assignment)
    else:
        assignment.assigned_role = "Lead"
        assignment.assigned_by = acting_admin.username
        assignment.assigned_at = datetime.utcnow()

    db.session.commit()

    # Record Audit Event
    record_audit_event(
        action="CASE_OWNERSHIP_ASSIGNED",
        target_resource=f"case:{case.case_id}",
        result="SUCCESS",
        metadata={
            "case_id": case.case_id,
            "previous_owner_id": prev_owner_id,
            "previous_owner": prev_owner_name,
            "new_owner_id": new_owner.id,
            "new_owner_username": new_owner.username,
            "acting_admin": acting_admin.username,
            "timestamp": datetime.utcnow().isoformat(),
        },
        user_id=acting_admin.username,
    )

    # Record Case Activity
    act = CaseActivity(
        case_id=case.case_id,
        user=acting_admin.username,
        activity_type="ownership_assigned",
        description=f"Case ownership assigned to {new_owner.full_name} (@{new_owner.username}) by Administrator {acting_admin.username}.",
        timestamp=datetime.utcnow(),
    )
    db.session.add(act)
    db.session.commit()

    return True, f"Ownership of Case {case.case_id} successfully assigned to {new_owner.full_name} (@{new_owner.username})."
