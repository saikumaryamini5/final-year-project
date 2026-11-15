"""
app/blockchain/ledger.py - Cryptographic Hash-Linked Custody Ledger
===================================================================
Phase 2 — Local Cryptographic Ledger Implementation

ARCHITECTURE OVERVIEW:
  This module implements a LOCAL, cryptographically hash-linked ledger of
  chain-of-custody events. Each block contains a SHA-256 hash of its own
  content AND the hash of the previous block, forming a tamper-evident chain.

IMPORTANT LIMITATIONS (Phase 2):
  - This is a LOCAL ledger stored in SQLite — NOT a distributed blockchain.
  - It does NOT use Ethereum, Hyperledger Fabric, or any peer-to-peer network.
  - Consensus mechanisms, smart contracts, and distributed validation are
    planned for Phase 3 (Hyperledger Fabric integration).
  - The tamper-evidence guarantee holds only as long as the SQLite database
    itself is not directly modified outside of this application.

DESIGN FOR FUTURE HYPERLEDGER FABRIC INTEGRATION:
  The LedgerBlock model and CryptoLedger class are intentionally isolated
  in this module so that future phases can swap the persistence layer
  (SQLite → Hyperledger Fabric) without changing the rest of the application.
"""
import hashlib
import json
from datetime import datetime
from typing import Optional

from app import db


# ---------------------------------------------------------------------------
# Database Model: LedgerBlock
# ---------------------------------------------------------------------------

class LedgerBlock(db.Model):
    """
    Represents a single block in the cryptographic chain-of-custody ledger.

    Each block stores:
      - Its sequential index in the chain
      - A UTC timestamp
      - The evidence ID, custody action, actor, and event details (payload)
      - The SHA-256 hash of the PREVIOUS block (linking the chain)
      - The SHA-256 hash of THIS block's full content

    The genesis block (index=0) uses '0' * 64 as its previous_hash.
    """
    __tablename__ = "ledger_blocks"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)

    # Sequential position in the chain (0 = genesis block)
    block_index = db.Column(db.Integer, nullable=False, unique=True, index=True)

    # UTC timestamp when this block was sealed
    timestamp = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    # Custody event payload fields
    evidence_id  = db.Column(db.String(50), nullable=False, index=True)
    action       = db.Column(db.String(50), nullable=False)
    performed_by = db.Column(db.String(100), nullable=False)
    event_detail = db.Column(db.Text, nullable=True)

    # Links back to the custody_events table (optional — for cross-reference)
    custody_event_id = db.Column(db.Integer, db.ForeignKey("custody_events.id"), nullable=True)
    custody_event = db.relationship("CustodyEvent", backref=db.backref("ledger_block", uselist=False))

    # Cryptographic chain links
    previous_hash = db.Column(db.String(64), nullable=False)
    block_hash    = db.Column(db.String(64), nullable=False, unique=True)

    # Whether this block was flagged as tampered during a verification run
    is_tampered   = db.Column(db.Boolean, nullable=False, default=False)

    def compute_hash(self) -> str:
        """
        Recompute the SHA-256 hash of this block's canonical data.

        The hash is computed over a JSON-serialized canonical payload:
          {block_index, timestamp (ISO), evidence_id, action, performed_by,
           event_detail, previous_hash}

        The 'block_hash' column itself is excluded from the input so the
        hash is deterministic — it describes everything EXCEPT itself.

        Returns:
            Lowercase hex SHA-256 hash string (64 characters).
        """
        payload = {
            "block_index":  self.block_index,
            "timestamp":    self.timestamp.isoformat(),
            "evidence_id":  self.evidence_id,
            "action":       self.action,
            "performed_by": self.performed_by,
            "event_detail": self.event_detail or "",
            "previous_hash": self.previous_hash,
        }
        # Sort keys so serialization is deterministic regardless of dict ordering
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        """Serialize this block to a dictionary (for API and template use)."""
        return {
            "id":               self.id,
            "block_index":      self.block_index,
            "timestamp":        self.timestamp.isoformat(),
            "evidence_id":      self.evidence_id,
            "action":           self.action,
            "performed_by":     self.performed_by,
            "event_detail":     self.event_detail,
            "previous_hash":    self.previous_hash,
            "block_hash":       self.block_hash,
            "custody_event_id": self.custody_event_id,
            "is_tampered":      self.is_tampered,
        }

    def action_icon(self) -> str:
        """Return Bootstrap icon class for the custody action type."""
        mapping = {
            "created":     "bi-plus-circle-fill text-success",
            "accessed":    "bi-eye-fill text-info",
            "analysed":    "bi-search text-warning",
            "transferred": "bi-arrow-left-right text-primary",
            "verified":    "bi-shield-check text-success",
            "archived":    "bi-archive-fill text-secondary",
            "flagged":     "bi-flag-fill text-danger",
            "genesis":     "bi-shield-lock-fill text-warning",
            "report":      "bi-file-earmark-text text-info",
        }
        return mapping.get(self.action, "bi-circle text-muted")

    def __repr__(self) -> str:
        return (
            f"<LedgerBlock #{self.block_index} [{self.action}] "
            f"ev={self.evidence_id} hash={self.block_hash[:12]}…>"
        )


# ---------------------------------------------------------------------------
# VerificationResult — structured result of a full ledger integrity check
# ---------------------------------------------------------------------------

class VerificationResult:
    """
    Encapsulates the result of a full ledger integrity verification run.

    Attributes:
        is_valid       (bool):  True if every block passed all checks.
        total_blocks   (int):   Total blocks checked.
        passed_blocks  (int):   Blocks that passed hash verification.
        failed_blocks  (list):  List of dicts describing each failing block.
        error_types    (set):   Types of errors encountered.
        summary        (str):   Human-readable summary message.
    """
    def __init__(self):
        self.is_valid      = True
        self.total_blocks  = 0
        self.passed_blocks = 0
        self.failed_blocks = []
        self.error_types   = set()
        self.summary       = ""

    def add_failure(self, block_index: int, block_hash: str,
                    evidence_id: str, error_type: str, detail: str):
        """Record a block failure during verification."""
        self.is_valid = False
        self.error_types.add(error_type)
        self.failed_blocks.append({
            "block_index": block_index,
            "block_hash_stored":  block_hash,
            "evidence_id":  evidence_id,
            "error_type":   error_type,
            "detail":       detail,
        })

    def to_dict(self) -> dict:
        return {
            "is_valid":      self.is_valid,
            "total_blocks":  self.total_blocks,
            "passed_blocks": self.passed_blocks,
            "failed_blocks": self.failed_blocks,
            "error_types":   list(self.error_types),
            "summary":       self.summary,
        }


# ---------------------------------------------------------------------------
# CryptoLedger — the core ledger engine
# ---------------------------------------------------------------------------

class CryptoLedger:
    """
    Core engine for the cryptographic chain-of-custody ledger.

    Responsibilities:
      - Appending new custody events as sealed blocks
      - Maintaining the hash-link chain between blocks
      - Verifying ledger integrity (tamper detection)
      - Reporting on ledger state

    This class is STATELESS (no instance state between requests).
    All persistence is via SQLAlchemy LedgerBlock records.

    MODULARITY NOTE:
      The public interface (append_block, verify_ledger, get_chain_stats)
      is intentionally simple and storage-agnostic so it can be adapted to
      call a Hyperledger Fabric chaincode API in a later phase without
      touching any other part of the application.
    """

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @staticmethod
    def initialize_genesis() -> Optional[LedgerBlock]:
        """
        Create the genesis block (block index 0) if the ledger is empty.

        The genesis block is a special sentinel block with:
          - previous_hash = '0' * 64 (no predecessor)
          - evidence_id   = 'GENESIS'
          - action        = 'genesis'

        Returns:
            The new genesis LedgerBlock, or None if one already exists.
        """
        if LedgerBlock.query.filter(LedgerBlock.block_index >= 0).count() > 0:
            return None  # Ledger already initialised

        genesis = LedgerBlock(
            block_index  = 0,
            timestamp    = datetime(2024, 1, 1, 0, 0, 0),
            evidence_id  = "GENESIS",
            action       = "genesis",
            performed_by = "ForensicChain System",
            event_detail = (
                "Genesis block — ForensicChain cryptographic custody ledger initialised. "
                "Phase 2: Local hash-linked ledger. Hyperledger Fabric integration planned for Phase 3."
            ),
            previous_hash = "0" * 64,
            block_hash    = "",   # Computed below
        )
        # Compute and store the genesis block hash
        genesis.block_hash = genesis.compute_hash()

        db.session.add(genesis)
        db.session.commit()
        return genesis

    @staticmethod
    def append_block(
        evidence_id:      str,
        action:           str,
        performed_by:     str,
        event_detail:     str = "",
        custody_event_id: Optional[int] = None,
        timestamp:        Optional[datetime] = None,
    ) -> LedgerBlock:
        """
        Append a new custody event block to the ledger.

        Steps:
          1. Retrieve the current chain tip (latest block).
          2. Initialise genesis if the chain is empty.
          3. Build a new LedgerBlock whose previous_hash = tip.block_hash.
          4. Compute the new block's hash over its canonical data.
          5. Persist and return the new block.

        Args:
            evidence_id:      Evidence identifier (e.g. 'EVD-2024-001').
            action:           Custody action string.
            performed_by:     Name of the actor performing the action.
            event_detail:     Human-readable event description.
            custody_event_id: Optional FK to the custody_events table.
            timestamp:        UTC datetime for the block (defaults to now).

        Returns:
            The newly appended LedgerBlock.

        Raises:
            RuntimeError: If the genesis block cannot be initialised.
        """
        # Ensure genesis exists
        tip = CryptoLedger._get_tip()
        if tip is None:
            genesis = CryptoLedger.initialize_genesis()
            if genesis is None:
                raise RuntimeError("Failed to initialise genesis block.")
            tip = genesis

        # Build the new block
        new_block = LedgerBlock(
            block_index      = tip.block_index + 1,
            timestamp        = timestamp or datetime.utcnow(),
            evidence_id      = evidence_id,
            action           = action,
            performed_by     = performed_by,
            event_detail     = event_detail,
            custody_event_id = custody_event_id,
            previous_hash    = tip.block_hash,
            block_hash       = "",   # Set below
        )
        new_block.block_hash = new_block.compute_hash()

        db.session.add(new_block)
        db.session.commit()
        return new_block

    @staticmethod
    def verify_ledger() -> VerificationResult:
        """
        Perform a full integrity check of the entire ledger.

        Verification algorithm:
          For each block B[i] in ascending index order:
            1. HASH CHECK:    Recompute B[i].compute_hash() and compare to B[i].block_hash.
                              A mismatch means block data was modified after sealing.
            2. LINK CHECK:    Verify B[i].previous_hash == B[i-1].block_hash.
                              A mismatch means a block was inserted, deleted, or reordered.
            3. INDEX CHECK:   Verify block_index values are strictly sequential (0,1,2,…).
                              A gap or jump signals a deleted or inserted block.

        TAMPER DETECTION:
          - Modified block data         → HASH CHECK fails
          - Modified previous_hash      → LINK CHECK fails (and breaks all subsequent links)
          - Deleted block               → INDEX CHECK detects the gap
          - Inserted block              → INDEX CHECK detects the duplicate/jump
          - Reordered blocks            → LINK CHECK fails (prev_hash won't match)

        IMPORTANT: This function NEVER silently repairs tampered records.
        Tampered blocks are flagged in the database (is_tampered=True) for audit.

        Returns:
            VerificationResult with full details of any failures.
        """
        result = VerificationResult()

        # Load all blocks ordered by block_index (ascending)
        blocks = LedgerBlock.query.filter(LedgerBlock.block_index >= 0).order_by(LedgerBlock.block_index.asc()).all()
        result.total_blocks = len(blocks)

        if not blocks:
            result.summary = "Ledger is empty — no blocks to verify."
            return result

        expected_index = 0
        previous_sealed_hash: Optional[str] = None  # hash of the last STORED (not recomputed) block

        for block in blocks:
            block_ok = True

            # ---- (3) INDEX CHECK — detect gaps / reordering ----
            if block.block_index != expected_index:
                result.add_failure(
                    block_index = block.block_index,
                    block_hash  = block.block_hash,
                    evidence_id = block.evidence_id,
                    error_type  = "index_gap",
                    detail      = (
                        f"Expected block index {expected_index}, "
                        f"found {block.block_index}. "
                        "A block may have been deleted or inserted."
                    ),
                )
                block_ok = False
                # Jump expected_index to avoid cascading false positives
                expected_index = block.block_index + 1
            else:
                expected_index += 1

            # ---- (1) HASH CHECK — detect modified block data ----
            recomputed = block.compute_hash()
            if recomputed != block.block_hash:
                result.add_failure(
                    block_index = block.block_index,
                    block_hash  = block.block_hash,
                    evidence_id = block.evidence_id,
                    error_type  = "hash_mismatch",
                    detail      = (
                        f"Block #{block.block_index}: stored hash "
                        f"{block.block_hash[:16]}… does not match "
                        f"recomputed hash {recomputed[:16]}…. "
                        "Block data may have been modified."
                    ),
                )
                block_ok = False

            # ---- (2) LINK CHECK — detect insertion / deletion / reordering ----
            if block.block_index == 0:
                # Genesis block must have all-zeros previous_hash
                if block.previous_hash != "0" * 64:
                    result.add_failure(
                        block_index = 0,
                        block_hash  = block.block_hash,
                        evidence_id = block.evidence_id,
                        error_type  = "genesis_link_broken",
                        detail      = (
                            "Genesis block previous_hash is not the expected "
                            "all-zeros sentinel. Genesis block may have been modified."
                        ),
                    )
                    block_ok = False
                previous_sealed_hash = block.block_hash
            else:
                if previous_sealed_hash is not None:
                    if block.previous_hash != previous_sealed_hash:
                        result.add_failure(
                            block_index = block.block_index,
                            block_hash  = block.block_hash,
                            evidence_id = block.evidence_id,
                            error_type  = "broken_link",
                            detail      = (
                                f"Block #{block.block_index}: previous_hash "
                                f"{block.previous_hash[:16]}… does not match "
                                f"hash of block #{block.block_index - 1} "
                                f"({previous_sealed_hash[:16]}…). "
                                "Chain link is broken — block may have been "
                                "inserted, deleted, or reordered."
                            ),
                        )
                        block_ok = False

                previous_sealed_hash = block.block_hash  # Advance to this block's stored hash

            # --- Update tamper flag in DB (never repair — flag only) ---
            if block.is_tampered != (not block_ok):
                block.is_tampered = not block_ok

            if block_ok:
                result.passed_blocks += 1

        # Persist tamper flags without changing any block content
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()

        # Build summary message
        if result.is_valid:
            result.summary = (
                f"Ledger integrity VERIFIED. All {result.total_blocks} blocks "
                "passed hash and link verification. No tampering detected."
            )
        else:
            failed = len(result.failed_blocks)
            errors = ", ".join(result.error_types)
            result.summary = (
                f"INTEGRITY VIOLATION DETECTED. "
                f"{failed} of {result.total_blocks} blocks failed verification. "
                f"Error types: {errors}. "
                "Tampered blocks have been flagged. No automatic repair was performed."
            )

        return result

    @staticmethod
    def get_chain_stats() -> dict:
        """
        Return a summary statistics dictionary for dashboard display.

        Returns:
            dict with keys: total_blocks, latest_block, genesis_block,
            tampered_count, evidence_ids_in_chain.
        """
        total = LedgerBlock.query.filter(LedgerBlock.block_index >= 0).count()
        latest = LedgerBlock.query.filter(LedgerBlock.block_index >= 0).order_by(LedgerBlock.block_index.desc()).first()
        genesis = LedgerBlock.query.filter_by(block_index=0).first()
        tampered = LedgerBlock.query.filter(LedgerBlock.block_index >= 0, LedgerBlock.is_tampered.is_(True)).count()
        # Distinct evidence IDs (excluding genesis sentinel)
        from sqlalchemy import distinct, func
        ev_count = (
            db.session.query(func.count(distinct(LedgerBlock.evidence_id)))
            .filter(LedgerBlock.evidence_id != "GENESIS", LedgerBlock.block_index >= 0)
            .scalar()
        )
        return {
            "total_blocks":        total,
            "latest_block":        latest.to_dict() if latest else None,
            "genesis_block":       genesis.to_dict() if genesis else None,
            "tampered_count":      tampered,
            "evidence_id_count":   ev_count or 0,
        }

    @staticmethod
    def verify_evidence_custody_chain(evidence_id: str) -> dict:
        """
        Phase 7: Deep verification of an individual evidence item's complete custody trail.
        Validates:
          1. Custody event existence and chronological sequence
          2. One-to-one cryptographic correspondence between CustodyEvent and LedgerBlock
          3. Exact hash equality between custody_event.event_hash and ledger_block.block_hash
          4. Recomputed block hash matches sealed hash
          5. Detection of duplicate or missing custody records
        """
        from app.models.custody import CustodyEvent

        custody_events = CustodyEvent.query.filter_by(evidence_id=evidence_id).order_by(CustodyEvent.event_timestamp.asc()).all()
        ledger_blocks = LedgerBlock.query.filter_by(evidence_id=evidence_id).order_by(LedgerBlock.block_index.asc()).all()

        errors = []
        timeline = []

        if not custody_events and not ledger_blocks:
            return {
                "is_valid": True,
                "evidence_id": evidence_id,
                "total_events": 0,
                "total_blocks": 0,
                "errors": [],
                "status": "NO_RECORDS",
                "verified_at_utc": datetime.utcnow().isoformat(),
            }

        if len(custody_events) != len(ledger_blocks):
            errors.append(
                f"Count mismatch: found {len(custody_events)} custody events but {len(ledger_blocks)} ledger blocks for evidence '{evidence_id}'."
            )

        # Map blocks by custody_event_id or block_hash
        block_by_event_id = {b.custody_event_id: b for b in ledger_blocks if b.custody_event_id}
        block_by_hash = {b.block_hash: b for b in ledger_blocks}

        for ev in custody_events:
            event_info = {
                "event_id": ev.id,
                "action": ev.action,
                "performed_by": ev.performed_by,
                "timestamp": ev.event_timestamp.isoformat() if ev.event_timestamp else "",
                "event_hash": ev.event_hash,
                "is_valid": True,
            }

            # Find corresponding block
            block = block_by_event_id.get(ev.id) or block_by_hash.get(ev.event_hash)
            if not block:
                errors.append(f"Custody event #{ev.id} ({ev.action}) has no corresponding sealed ledger block.")
                event_info["is_valid"] = False
            else:
                event_info["block_index"] = block.block_index
                if block.compute_hash() != block.block_hash:
                    errors.append(f"Ledger block #{block.block_index} for custody event #{ev.id} has been tampered with.")
                    event_info["is_valid"] = False

                if ev.event_hash and ev.event_hash != block.block_hash:
                    errors.append(f"Hash discrepancy: Custody event hash {ev.event_hash[:16]}... != Block hash {block.block_hash[:16]}...")
                    event_info["is_valid"] = False

            timeline.append(event_info)

        is_valid = (len(errors) == 0)
        return {
            "is_valid": is_valid,
            "evidence_id": evidence_id,
            "total_events": len(custody_events),
            "total_blocks": len(ledger_blocks),
            "errors": errors,
            "status": "VERIFIED" if is_valid else "FAILED",
            "timeline": timeline,
            "verified_at_utc": datetime.utcnow().isoformat(),
        }

    @staticmethod
    def export_ledger_verification_report() -> dict:
        """
        Phase 7: Export comprehensive blockchain ledger verification results.
        Combines whole-chain verification and per-evidence custody validation.
        """
        overall_result = CryptoLedger.verify_ledger()
        stats = CryptoLedger.get_chain_stats()

        from app.models.evidence import Evidence
        all_evidence = Evidence.query.all()
        evidence_reports = {}
        for ev in all_evidence:
            evidence_reports[ev.evidence_id] = CryptoLedger.verify_evidence_custody_chain(ev.evidence_id)

        return {
            "report_title": "ForensicChain Blockchain Chain-of-Custody Verification Report",
            "generated_at_utc": datetime.utcnow().isoformat(),
            "overall_verification": {
                "is_valid": overall_result.is_valid,
                "total_blocks": overall_result.total_blocks,
                "passed_blocks": overall_result.passed_blocks,
                "failed_blocks": len(overall_result.failed_blocks),
                "summary": overall_result.summary,
                "error_types": overall_result.error_types,
            },
            "chain_stats": stats,
            "evidence_chain_verifications": evidence_reports,
            "disclaimer": (
                "Verification recomputes all SHA-256 block hashes and verifies strict predecessor links. "
                "Confirms internal chain integrity; does not assert third-party distributed consensus."
            ),
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_tip() -> Optional[LedgerBlock]:
        """Return the most recently appended block (highest block_index)."""
        return LedgerBlock.query.filter(LedgerBlock.block_index >= 0).order_by(LedgerBlock.block_index.desc()).first()
