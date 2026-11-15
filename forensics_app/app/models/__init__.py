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
    ROLE_ADMINISTRATOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_AUDITOR,
    ROLE_READ_ONLY_REVIEWER,
    ALL_ROLES,
    ROLE_PERMISSIONS,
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
    "ROLE_ADMINISTRATOR",
    "ROLE_LEAD_INVESTIGATOR",
    "ROLE_FORENSIC_EXAMINER",
    "ROLE_AUDITOR",
    "ROLE_READ_ONLY_REVIEWER",
    "ALL_ROLES",
    "ROLE_PERMISSIONS",
]
