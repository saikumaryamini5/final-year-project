"""
app/models/investigation.py - Investigation Case & Findings Database Models
=============================================================================
Phase 4 — Advanced Forensic Investigation & Case Management
"""
import json
from datetime import datetime
from app import db


class Investigation(db.Model):
    """
    Represents a corporate insider-threat investigation case.
    Multiple evidence items, notes, and findings belong to an investigation case.
    """
    __tablename__ = "investigations"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # Unique case identifier (e.g. CASE-2024-INS-001)
    case_id = db.Column(db.String(50), unique=True, nullable=False, index=True)

    # Case title and description
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)

    # Case lifecycle status: pending | active | suspended | closed
    status = db.Column(db.String(50), nullable=False, default="pending")

    # Severity level: low | medium | high | critical
    severity = db.Column(db.String(20), nullable=False, default="medium")

    # Personnel
    assigned_to = db.Column(db.String(100), nullable=True)
    created_by = db.Column(db.String(100), nullable=False)

    # Timestamps
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    notes = db.relationship(
        "InvestigationNote",
        backref="case",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="InvestigationNote.created_at.desc()",
    )
    findings = db.relationship(
        "InvestigationFinding",
        backref="case",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="InvestigationFinding.created_at.desc()",
    )
    evidence_items = db.relationship(
        "Evidence",
        backref="case_investigation",
        lazy="dynamic",
        primaryjoin="Investigation.case_id == foreign(Evidence.case_id)",
    )
    # Phase 6: Collaboration Relationships
    assignments = db.relationship(
        "CaseAssignment",
        backref="case",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    tasks = db.relationship(
        "CaseTask",
        backref="case",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="CaseTask.created_at.desc()",
    )
    activities = db.relationship(
        "CaseActivity",
        backref="case",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="CaseActivity.timestamp.desc()",
    )

    def severity_badge_class(self) -> str:
        """Return a Bootstrap badge class for the severity level."""
        mapping = {
            "critical": "badge-danger",
            "high":     "badge-warning",
            "medium":   "badge-info",
            "low":      "badge-secondary",
        }
        return mapping.get(self.severity.lower(), "badge-secondary")

    def status_badge_class(self) -> str:
        """Return a Bootstrap badge class for the investigation status."""
        mapping = {
            "active":    "badge-success",
            "pending":   "badge-warning",
            "suspended": "badge-secondary",
            "closed":    "badge-dark",
        }
        return mapping.get(self.status.lower(), "badge-secondary")

    def to_dict(self) -> dict:
        """Serialize the investigation to a dictionary."""
        return {
            "id": self.id,
            "case_id": self.case_id,
            "title": self.title,
            "description": self.description,
            "status": self.status,
            "severity": self.severity,
            "assigned_to": self.assigned_to,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "evidence_count": self.evidence_items.count() if hasattr(self, "evidence_items") else 0,
            "findings_count": self.findings.count() if hasattr(self, "findings") else 0,
            "notes_count": self.notes.count() if hasattr(self, "notes") else 0,
        }

    def __repr__(self) -> str:
        return f"<Investigation {self.case_id}: {self.title}>"


class InvestigationNote(db.Model):
    """
    Investigator field note or lead associated with a case.
    """
    __tablename__ = "investigation_notes"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    case_id = db.Column(db.String(50), db.ForeignKey("investigations.case_id"), nullable=False, index=True)
    author = db.Column(db.String(100), nullable=False)
    content = db.Column(db.Text, nullable=False)
    note_type = db.Column(db.String(50), default="observation")  # observation | lead | hypothesis | conclusion
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    # Phase 6: Note modification tracking
    updated_at = db.Column(db.DateTime, nullable=True)
    modified_by = db.Column(db.String(100), nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "author": self.author,
            "content": self.content,
            "note_type": self.note_type,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "modified_by": self.modified_by,
        }


class InvestigationFinding(db.Model):
    """
    Formal suspicious indicator or analytical finding recorded during the investigation.
    """
    __tablename__ = "investigation_findings"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    case_id = db.Column(db.String(50), db.ForeignKey("investigations.case_id"), nullable=False, index=True)
    evidence_id = db.Column(db.String(50), nullable=True, index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False, default="MEDIUM")  # LOW | MEDIUM | HIGH | CRITICAL
    category = db.Column(db.String(100), nullable=False, default="general")
    supporting_records = db.Column(db.Text, nullable=True)  # JSON serialized list of supporting quotes/metadata
    status = db.Column(db.String(50), default="open")  # open | verified | dismissed
    # Phase 6: Finding classification: observed_fact | analytical_interpretation | hypothesis | pending_verification
    finding_type = db.Column(db.String(50), nullable=False, default="observed_fact")
    created_by = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    def risk_badge_class(self) -> str:
        mapping = {
            "critical": "badge-danger",
            "high": "badge-warning",
            "medium": "badge-info",
            "low": "badge-secondary",
        }
        return mapping.get(self.risk_level.lower(), "badge-secondary")

    def get_supporting_records_list(self) -> list:
        if not self.supporting_records:
            return []
        try:
            return json.loads(self.supporting_records)
        except Exception:
            return [self.supporting_records]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "evidence_id": self.evidence_id,
            "title": self.title,
            "description": self.description,
            "risk_level": self.risk_level,
            "category": self.category,
            "supporting_records": self.get_supporting_records_list(),
            "status": self.status,
            "finding_type": self.finding_type,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat(),
        }
