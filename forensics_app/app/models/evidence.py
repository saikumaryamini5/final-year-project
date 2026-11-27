"""
app/models/evidence.py - Evidence Database Model
Stores metadata for each uploaded forensic evidence file.
"""
from datetime import datetime
from app import db


class Evidence(db.Model):
    """
    Represents a single piece of digital forensic evidence.
    Stores metadata about the file — the actual file is stored on disk.
    """
    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # Unique identifier for this evidence item (e.g. EVD-2024-001)
    evidence_id = db.Column(db.String(50), unique=True, nullable=False, index=True)

    # Case this evidence belongs to
    case_id = db.Column(db.String(50), nullable=False, index=True)

    # File metadata
    filename = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=True)
    file_type = db.Column(db.String(50), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)       # Size in bytes

    # SHA-256 hash of the file at upload time (integrity anchor)
    sha256_hash = db.Column(db.String(64), nullable=False)

    # Where the file is stored relative to the uploads folder
    storage_path = db.Column(db.String(512), nullable=True)

    # Source social media or messaging platform
    source_platform = db.Column(db.String(100), nullable=True)

    # Evidence lifecycle status
    status = db.Column(
        db.String(50),
        nullable=False,
        default="pending"
        # Values: pending | verified | under_analysis | archived | flagged
    )

    # Who uploaded this evidence item & user ownership
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    uploaded_by = db.Column(db.String(100), nullable=False)

    # Timestamps
    upload_timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    last_accessed = db.Column(db.DateTime, nullable=True)

    # Free-text notes from the investigator
    notes = db.Column(db.Text, nullable=True)

    # Phase 6: Acquisition Metadata & Examiner Identification
    acquisition_method = db.Column(db.String(100), nullable=True, default="Logical Forensics Export")
    acquisition_tool = db.Column(db.String(100), nullable=True, default="ForensicChain Evidence Ingestion Engine")
    acquisition_timestamp = db.Column(db.DateTime, nullable=True)
    acquisition_examiner = db.Column(db.String(100), nullable=True)
    source_description = db.Column(db.Text, nullable=True)

    # Relationship: verification logs
    verification_logs = db.relationship(
        "EvidenceVerificationLog",
        backref="evidence_item",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="EvidenceVerificationLog.verification_timestamp.desc()",
    )

    # Relationship: all custody events tied to this evidence
    custody_events = db.relationship(
        "CustodyEvent",
        backref="evidence_item",
        lazy="dynamic",
        foreign_keys="CustodyEvent.evidence_id",
        primaryjoin="Evidence.evidence_id == CustodyEvent.evidence_id",
    )

    # Relationship: all cryptographic ledger blocks tied to this evidence
    ledger_blocks = db.relationship(
        "LedgerBlock",
        backref="evidence_item",
        lazy="dynamic",
        foreign_keys="LedgerBlock.evidence_id",
        primaryjoin="Evidence.evidence_id == LedgerBlock.evidence_id",
    )

    def file_size_human(self) -> str:
        """Return a human-readable file size string."""
        size = self.file_size
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"

    def status_badge_class(self) -> str:
        """Return a Bootstrap badge class for the current status."""
        mapping = {
            "verified":       "badge-success",
            "under_analysis": "badge-warning",
            "pending":        "badge-secondary",
            "archived":       "badge-info",
            "flagged":        "badge-danger",
        }
        return mapping.get(self.status, "badge-secondary")

    def to_dict(self) -> dict:
        """Serialize the evidence record to a dictionary."""
        return {
            "id": self.id,
            "evidence_id": self.evidence_id,
            "case_id": self.case_id,
            "filename": self.filename,
            "file_type": self.file_type,
            "file_size": self.file_size,
            "file_size_human": self.file_size_human(),
            "sha256_hash": self.sha256_hash,
            "source_platform": self.source_platform,
            "status": self.status,
            "uploaded_by": self.uploaded_by,
            "upload_timestamp": self.upload_timestamp.isoformat(),
            "notes": self.notes,
            "acquisition_method": self.acquisition_method,
            "acquisition_tool": self.acquisition_tool,
            "acquisition_timestamp": self.acquisition_timestamp.isoformat() if self.acquisition_timestamp else None,
            "acquisition_examiner": self.acquisition_examiner,
            "source_description": self.source_description,
        }

    def __repr__(self) -> str:
        return f"<Evidence {self.evidence_id}: {self.filename}>"
