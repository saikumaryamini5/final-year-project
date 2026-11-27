"""
app/models/user.py - User Accounts, RBAC, Tasks, Activities, Verification & Audit Models
========================================================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
"""
import hashlib
import json
import uuid
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from app import db

# ---------------------------------------------------------------------------
# RBAC Roles & Permissions
# ---------------------------------------------------------------------------

ROLE_ADMINISTRATOR = "Administrator"
ROLE_LEAD_INVESTIGATOR = "Lead Investigator"
ROLE_FORENSIC_EXAMINER = "Forensic Examiner"
ROLE_AUDITOR = "Auditor"
ROLE_READ_ONLY_REVIEWER = "Read-Only Reviewer"

ALL_ROLES = [
    ROLE_ADMINISTRATOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_AUDITOR,
    ROLE_READ_ONLY_REVIEWER,
]

# Account Lifecycle States (Separate from Email Verification)
ACCOUNT_STATUS_ACTIVE = "active"
ACCOUNT_STATUS_PENDING_VERIFICATION = "pending_verification"
ACCOUNT_STATUS_SUSPENDED = "suspended"
ACCOUNT_STATUS_REJECTED = "rejected"

ALL_ACCOUNT_STATUSES = [
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_PENDING_VERIFICATION,
    ACCOUNT_STATUS_SUSPENDED,
    ACCOUNT_STATUS_REJECTED,
]

ROLE_PERMISSIONS = {
    ROLE_ADMINISTRATOR: {
        "manage_users",
        "manage_cases",
        "view_cases",
        "upload_evidence",
        "analyze_evidence",
        "verify_evidence",
        "add_findings",
        "view_blockchain",
        "generate_reports",
        "review_audit_logs",
        "backup_recovery",
        "assign_investigators",
        "manage_tasks",
        "sign_reports",
    },
    ROLE_LEAD_INVESTIGATOR: {
        "manage_cases",
        "view_cases",
        "upload_evidence",
        "analyze_evidence",
        "verify_evidence",
        "add_findings",
        "view_blockchain",
        "generate_reports",
        "assign_investigators",
        "manage_tasks",
        "sign_reports",
    },
    ROLE_FORENSIC_EXAMINER: {
        "view_cases",
        "upload_evidence",
        "analyze_evidence",
        "verify_evidence",
        "add_findings",
        "view_blockchain",
        "generate_reports",
        "manage_tasks",
    },
    ROLE_AUDITOR: {
        "view_cases",
        "verify_evidence",
        "view_blockchain",
        "review_audit_logs",
        "generate_reports",
        "verify_reports",
        "backup_recovery",
    },
    ROLE_READ_ONLY_REVIEWER: {
        "view_cases",
        "view_blockchain",
    },
}


class User(db.Model):
    """
    User account model for authenticated investigators and system personnel.
    """
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(50), nullable=False, default=ROLE_FORENSIC_EXAMINER)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    must_change_password = db.Column(db.Boolean, nullable=False, default=False)
    password_changed_at = db.Column(db.DateTime, nullable=True)
    session_token = db.Column(db.String(64), nullable=True)

    # Phase 7.1: Two-Step Email Verification & Approval Workflow
    email_verified = db.Column(db.Boolean, nullable=False, default=True)
    pending_approval = db.Column(db.Boolean, nullable=False, default=False)
    approved_by = db.Column(db.String(100), nullable=True)
    approved_at = db.Column(db.DateTime, nullable=True)

    # Account Lifecycle State (active | pending_verification | suspended | rejected)
    status = db.Column(db.String(30), nullable=False, default=ACCOUNT_STATUS_ACTIVE)

    @property
    def lifecycle_status(self) -> str:
        """Return clear human-readable lifecycle state."""
        if self.status == ACCOUNT_STATUS_SUSPENDED or not self.is_active:
            return "Suspended"
        if self.status == ACCOUNT_STATUS_REJECTED:
            return "Rejected"
        if not self.email_verified or self.status == ACCOUNT_STATUS_PENDING_VERIFICATION:
            return "Email Pending"
        if self.role != ROLE_READ_ONLY_REVIEWER and self.pending_approval:
            return "Approval Pending"
        return "Active"

    # Relationships
    assignments = db.relationship("CaseAssignment", backref="user", lazy="dynamic", cascade="all, delete-orphan")

    def set_password(self, password: str) -> None:
        """Hash password using secure PBKDF2/SHA256."""
        self.password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    def check_password(self, password: str) -> bool:
        """Verify plain-text password against stored hash."""
        if not self.password_hash:
            return False
        return check_password_hash(self.password_hash, password)

    def has_permission(self, permission: str) -> bool:
        """Check whether user's role has the requested permission."""
        if self.is_active is False:
            return False
        perms = ROLE_PERMISSIONS.get(self.role, set())
        return permission in perms

    def can_access_case(self, case_id: str) -> bool:
        """
        Check whether user has access to a specific case.
        Administrators and Auditors have access to all cases.
        Others must be creator, direct assignee, owner, or in CaseAssignment.
        """
        if self.is_active is False:
            return False
        if self.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR):
            return True

        from app.models.investigation import Investigation
        case = Investigation.query.filter_by(case_id=case_id).first()
        if not case:
            return False
        if hasattr(case, "owner_id") and case.owner_id is not None and case.owner_id == self.id:
            return True
        if case.created_by == self.username or case.assigned_to == self.username:
            return True
        if case.assigned_to == self.full_name:
            return True

        # Check explicit assignments
        assigned = CaseAssignment.query.filter_by(case_id=case_id, user_id=self.id).first()
        return assigned is not None

    def can_access_evidence(self, evidence_or_id) -> bool:
        """
        Check whether user has access to a specific evidence item.
        Administrators and Auditors have access to all evidence.
        Others must have access to the parent case or be the uploader/owner.
        """
        if self.is_active is False:
            return False
        if self.role in (ROLE_ADMINISTRATOR, ROLE_AUDITOR):
            return True

        from app.models.evidence import Evidence
        if isinstance(evidence_or_id, Evidence):
            evidence = evidence_or_id
        else:
            evidence = Evidence.query.filter_by(evidence_id=str(evidence_or_id)).first()

        if not evidence:
            return False

        if hasattr(evidence, "owner_id") and evidence.owner_id is not None and evidence.owner_id == self.id:
            return True
        if evidence.uploaded_by == self.username or evidence.uploaded_by == self.full_name:
            return True

        if evidence.case_id:
            return self.can_access_case(evidence.case_id)

        return False

    def to_dict(self) -> dict:
        """Serialize user public attributes (NEVER exposes password hash)."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "failed_login_attempts": self.failed_login_attempts,
            "must_change_password": self.must_change_password,
            "password_changed_at": self.password_changed_at.isoformat() if self.password_changed_at else None,
            "email_verified": self.email_verified,
            "pending_approval": self.pending_approval,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "status": self.status,
            "lifecycle_status": self.lifecycle_status,
        }

    def __repr__(self) -> str:
        return f"<User {self.username} [{self.role}]>"


class CaseAssignment(db.Model):
    """
    Investigator assignment linking a user to an investigation case.
    """
    __tablename__ = "case_assignments"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    case_id = db.Column(db.String(50), db.ForeignKey("investigations.case_id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    assigned_role = db.Column(db.String(50), nullable=False, default="Examiner")
    assigned_by = db.Column(db.String(100), nullable=False)
    assigned_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "user_id": self.user_id,
            "username": self.user.username if self.user else None,
            "full_name": self.user.full_name if self.user else None,
            "assigned_role": self.assigned_role,
            "assigned_by": self.assigned_by,
            "assigned_at": self.assigned_at.isoformat() if self.assigned_at else None,
        }


class CaseTask(db.Model):
    """
    Collaborative investigation task assigned to an investigator.
    """
    __tablename__ = "case_tasks"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    case_id = db.Column(db.String(50), db.ForeignKey("investigations.case_id"), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)
    assigned_to = db.Column(db.String(100), nullable=True)  # username or full name
    priority = db.Column(db.String(20), nullable=False, default="medium")  # low | medium | high | critical
    status = db.Column(db.String(20), nullable=False, default="pending")    # pending | in_progress | completed | blocked
    created_by = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    due_date = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    completed_by = db.Column(db.String(100), nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "title": self.title,
            "description": self.description,
            "assigned_to": self.assigned_to,
            "priority": self.priority,
            "status": self.status,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "due_date": self.due_date.isoformat() if self.due_date else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "completed_by": self.completed_by,
        }


class CaseActivity(db.Model):
    """
    Chronological activity stream of collaborative actions on a case.
    """
    __tablename__ = "case_activities"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    case_id = db.Column(db.String(50), db.ForeignKey("investigations.case_id"), nullable=False, index=True)
    user = db.Column(db.String(100), nullable=False)
    activity_type = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "case_id": self.case_id,
            "user": self.user,
            "activity_type": self.activity_type,
            "description": self.description,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class EvidenceVerificationLog(db.Model):
    """
    Records every SHA-256 and file size integrity verification performed on an evidence item.
    """
    __tablename__ = "evidence_verification_logs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    evidence_id = db.Column(db.String(50), db.ForeignKey("evidence.evidence_id"), nullable=False, index=True)
    examiner = db.Column(db.String(100), nullable=False)
    verification_timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    expected_hash = db.Column(db.String(64), nullable=False)
    calculated_hash = db.Column(db.String(64), nullable=False)
    expected_size = db.Column(db.Integer, nullable=True)
    actual_size = db.Column(db.Integer, nullable=True)
    status = db.Column(db.String(20), nullable=False)  # PASS | FAIL
    details = db.Column(db.Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "evidence_id": self.evidence_id,
            "examiner": self.examiner,
            "verification_timestamp": self.verification_timestamp.isoformat() if self.verification_timestamp else None,
            "expected_hash": self.expected_hash,
            "calculated_hash": self.calculated_hash,
            "expected_size": self.expected_size,
            "actual_size": self.actual_size,
            "status": self.status,
            "details": self.details,
        }


class AuditLog(db.Model):
    """
    Centralized, tamper-evident system audit log with cryptographic hash-chaining.
    Phase 7: Each event contains previous_hash and current_hash linking to predecessor.
    """
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    event_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.String(100), nullable=False, index=True)
    action = db.Column(db.String(100), nullable=False, index=True)
    target_resource = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    result = db.Column(db.String(20), nullable=False)  # SUCCESS | FAILURE | DENIED
    metadata_json = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(50), nullable=True)

    # Phase 7: Cryptographic Hash-Chain Linkage
    previous_hash = db.Column(db.String(64), nullable=False, default="0" * 64)
    current_hash = db.Column(db.String(64), nullable=False, default="")
    resource_type = db.Column(db.String(50), nullable=True)
    resource_id = db.Column(db.String(100), nullable=True)

    def compute_hash(self) -> str:
        """
        Recompute the SHA-256 hash of this audit event's canonical payload.
        Canonical serialization guarantees deterministic hashing regardless of key order.
        """
        payload = {
            "event_id": self.event_id,
            "user_id": self.user_id,
            "action": self.action,
            "target_resource": self.target_resource,
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
            "result": self.result,
            "resource_type": self.resource_type or "",
            "resource_id": self.resource_id or "",
            "previous_hash": self.previous_hash or ("0" * 64),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def get_metadata(self) -> dict:
        if not self.metadata_json:
            return {}
        try:
            return json.loads(self.metadata_json)
        except Exception:
            return {"raw": self.metadata_json}

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "user_id": self.user_id,
            "action": self.action,
            "target_resource": self.target_resource,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "result": self.result,
            "metadata": self.get_metadata(),
            "ip_address": self.ip_address,
            "previous_hash": self.previous_hash,
            "current_hash": self.current_hash,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
        }

    def __repr__(self) -> str:
        return f"<AuditLog {self.event_id} [{self.action}] result={self.result} hash={self.current_hash[:8]}...>"


class ExportedReport(db.Model):
    """
    Metadata and cryptographic signature record for exported forensic reports.
    """
    __tablename__ = "exported_reports"

    report_id = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    case_id = db.Column(db.String(50), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(512), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False)
    generated_by = db.Column(db.String(100), nullable=False)
    generated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    # Digital signature fields
    is_signed = db.Column(db.Boolean, nullable=False, default=False)
    signature = db.Column(db.Text, nullable=True)
    signing_key_id = db.Column(db.String(100), nullable=True)
    signer_identity = db.Column(db.String(100), nullable=True)

    # Verification cross-references
    evidence_hashes_json = db.Column(db.Text, nullable=True)
    blockchain_tip_hash = db.Column(db.String(64), nullable=True)

    def get_evidence_hashes(self) -> list:
        if not self.evidence_hashes_json:
            return []
        try:
            return json.loads(self.evidence_hashes_json)
        except Exception:
            return []

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "case_id": self.case_id,
            "filename": self.filename,
            "file_size": self.file_size,
            "sha256_hash": self.sha256_hash,
            "generated_by": self.generated_by,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
            "is_signed": self.is_signed,
            "signature": self.signature,
            "signing_key_id": self.signing_key_id,
            "signer_identity": self.signer_identity,
            "blockchain_tip_hash": self.blockchain_tip_hash,
        }


class OTPChallenge(db.Model):
    """
    Two-Step Verification & Email Verification OTP challenge ledger.
    Stores cryptographically salted SHA-256 hashes of 6-digit OTP codes.
    Plaintext OTPs are NEVER stored or persisted.
    """
    __tablename__ = "otp_challenges"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    challenge_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    otp_hash = db.Column(db.String(128), nullable=False)
    salt = db.Column(db.String(64), nullable=False)
    purpose = db.Column(db.String(32), nullable=False, index=True)  # 'login', 'email_verification', 'registration', 'password_reset'
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    max_attempts = db.Column(db.Integer, nullable=False, default=5)
    consumed_at = db.Column(db.DateTime, nullable=True)
    ip_address = db.Column(db.String(50), nullable=True)

    # Relationship back to User
    user = db.relationship("User", backref=db.backref("otp_challenges", lazy="dynamic", cascade="all, delete-orphan"))

    def set_otp(self, otp_code: str) -> None:
        """Hash and salt the OTP code using SHA-256."""
        import secrets
        self.salt = secrets.token_hex(16)
        payload = f"{self.salt}:{otp_code.strip()}"
        self.otp_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def verify_otp(self, otp_code: str) -> bool:
        """
        Verify the candidate OTP code against the salted hash.
        Checks expiration, attempts limit, and consumed status.
        Increments attempts count on failed match.
        """
        import secrets
        if self.consumed_at is not None:
            return False
        if datetime.utcnow() > self.expires_at:
            return False
        if self.attempts >= self.max_attempts:
            return False

        payload = f"{self.salt}:{otp_code.strip()}"
        computed_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        if secrets.compare_digest(self.otp_hash, computed_hash):
            return True

        self.attempts += 1
        return False

    def is_valid(self) -> bool:
        """Check if challenge is live, unconsumed, and has remaining attempts."""
        return (
            self.consumed_at is None
            and datetime.utcnow() <= self.expires_at
            and self.attempts < self.max_attempts
        )

    def to_dict(self) -> dict:
        return {
            "challenge_id": self.challenge_id,
            "user_id": self.user_id,
            "purpose": self.purpose,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "consumed": self.consumed_at is not None,
        }

    def __repr__(self) -> str:
        return f"<OTPChallenge {self.challenge_id} user={self.user_id} purpose={self.purpose} consumed={self.consumed_at is not None}>"


class PasswordResetToken(db.Model):
    """
    Time-limited, single-use password reset tokens.
    Stores cryptographically secure SHA-256 token hashes.
    """
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    token_hash = db.Column(db.String(128), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    used_at = db.Column(db.DateTime, nullable=True)

    # Relationship back to User
    user = db.relationship("User", backref=db.backref("password_reset_tokens", lazy="dynamic", cascade="all, delete-orphan"))

    @classmethod
    def create_for_user(cls, user_id: int, expiry_minutes: int = 15):
        """Generate a random 32-byte URL-safe token, hash it, and return (raw_token, token_obj)."""
        import secrets
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = datetime.utcnow() + timedelta(minutes=expiry_minutes)
        token_obj = cls(
            token_hash=token_hash,
            user_id=user_id,
            expires_at=expires_at,
        )
        return raw_token, token_obj

    def is_valid(self) -> bool:
        return self.used_at is None and datetime.utcnow() <= self.expires_at

    def to_dict(self) -> dict:
        return {
            "user_id": self.user_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "used": self.used_at is not None,
        }

    def __repr__(self) -> str:
        return f"<PasswordResetToken user={self.user_id} valid={self.is_valid()}>"
