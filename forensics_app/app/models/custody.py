"""
app/models/custody.py - Chain of Custody Database Model
Records every significant action performed on a piece of evidence.

DESIGN NOTE:
  This table is designed with future blockchain integration in mind.
  Each event stores a 'previous_event_hash' and an 'event_hash' field
  to form a hash-linked chain structure — analogous to a blockchain.
  In Phase 1, these fields are populated with placeholder values.
  Full cryptographic chaining will be implemented in a later phase.
"""
from datetime import datetime
from app import db


class CustodyEvent(db.Model):
    """
    Represents a single chain-of-custody event for a piece of evidence.

    Fields 'previous_event_hash' and 'event_hash' are reserved for future
    blockchain integration and are NOT active cryptographic proofs in Phase 1.
    """
    __tablename__ = "custody_events"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # Links to the Evidence table via evidence_id string (not FK integer)
    evidence_id = db.Column(db.String(50), db.ForeignKey("evidence.evidence_id"), nullable=False, index=True)

    # Type of action performed on the evidence
    action = db.Column(
        db.String(50),
        nullable=False
        # Values: created | accessed | analysed | transferred | verified | archived | flagged
    )

    # Who performed this action
    performed_by = db.Column(db.String(100), nullable=False)

    # Human-readable description of what happened
    event_detail = db.Column(db.Text, nullable=True)

    # When this event occurred
    event_timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    # --- Future Blockchain Integration Fields ---
    # Hash of the previous custody event (forms a hash-linked chain)
    # Placeholder: populated with zeros until blockchain module is implemented.
    previous_event_hash = db.Column(db.String(64), nullable=False, default="0" * 64)

    # Hash of this event's data (computed when blockchain module is active)
    # Placeholder: 'pending_blockchain_integration' until Phase 2+.
    event_hash = db.Column(db.String(255), nullable=False, default="pending_blockchain_integration")

    def action_icon(self) -> str:
        """Return a Bootstrap icon class for the action type."""
        mapping = {
            "created":     "bi-plus-circle-fill text-success",
            "accessed":    "bi-eye-fill text-info",
            "analysed":    "bi-search text-warning",
            "transferred": "bi-arrow-left-right text-primary",
            "verified":    "bi-shield-check text-success",
            "archived":    "bi-archive-fill text-secondary",
            "flagged":     "bi-flag-fill text-danger",
        }
        return mapping.get(self.action, "bi-circle text-muted")

    def to_dict(self) -> dict:
        """Serialize the custody event to a dictionary."""
        return {
            "id": self.id,
            "evidence_id": self.evidence_id,
            "action": self.action,
            "performed_by": self.performed_by,
            "event_detail": self.event_detail,
            "event_timestamp": self.event_timestamp.isoformat(),
            "previous_event_hash": self.previous_event_hash,
            "event_hash": self.event_hash,
        }

    def __repr__(self) -> str:
        return f"<CustodyEvent #{self.id} [{self.action}] on {self.evidence_id}>"
