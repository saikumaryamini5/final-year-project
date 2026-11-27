"""
app/models/__init__.py
Exposes all models for easy import across the application.
"""
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation, InvestigationNote, InvestigationFinding
from app.models.user import (
    User,
    CaseAssignment,
    CaseTask,
    CaseActivity,
    EvidenceVerificationLog,
    AuditLog,
    ExportedReport,
    OTPChallenge,
    PasswordResetToken,
    ROLE_ADMINISTRATOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_AUDITOR,
    ROLE_READ_ONLY_REVIEWER,
    ALL_ROLES,
    ROLE_PERMISSIONS,
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_PENDING_VERIFICATION,
    ACCOUNT_STATUS_SUSPENDED,
    ACCOUNT_STATUS_REJECTED,
    ALL_ACCOUNT_STATUSES,
)

__all__ = [
    "Evidence",
    "CustodyEvent",
    "Investigation",
    "InvestigationNote",
    "InvestigationFinding",
    "User",
    "CaseAssignment",
    "CaseTask",
    "CaseActivity",
    "EvidenceVerificationLog",
    "AuditLog",
    "ExportedReport",
    "OTPChallenge",
    "PasswordResetToken",
    "ROLE_ADMINISTRATOR",
    "ROLE_LEAD_INVESTIGATOR",
    "ROLE_FORENSIC_EXAMINER",
    "ROLE_AUDITOR",
    "ROLE_READ_ONLY_REVIEWER",
    "ALL_ROLES",
    "ROLE_PERMISSIONS",
    "ACCOUNT_STATUS_ACTIVE",
    "ACCOUNT_STATUS_PENDING_VERIFICATION",
    "ACCOUNT_STATUS_SUSPENDED",
    "ACCOUNT_STATUS_REJECTED",
    "ALL_ACCOUNT_STATUSES",
]
