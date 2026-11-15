"""
tests/test_phase2_validation.py
Validation & Test Suite for Phase 2: Cryptographic Chain-of-Custody

This test suite runs against an isolated SQLite test database (test_ledger.db)
to ensure actual project evidence in forensics.db is NEVER corrupted.
"""
import io
import os
import sys
import unittest
from datetime import datetime
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app, db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.blockchain.ledger import LedgerBlock, CryptoLedger, VerificationResult


class Phase2ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Configure dedicated isolated SQLite test database
        cls.test_db_path = Path(__file__).resolve().parent / "test_ledger.db"
        if cls.test_db_path.exists():
            try:
                cls.test_db_path.unlink()
            except Exception:
                pass

        os.environ["DATABASE_URL"] = f"sqlite:///{cls.test_db_path}"
        os.environ["FLASK_ENV"] = "testing"

        cls.app = create_app("testing")
        cls.app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{cls.test_db_path}"
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        # Clean up test database file
        with cls.app.app_context():
            db.session.remove()
            db.drop_all()
        if cls.test_db_path.exists():
            try:
                cls.test_db_path.unlink()
            except Exception:
                pass

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        # Clean test tables
        LedgerBlock.query.delete()
        CustodyEvent.query.delete()
        Evidence.query.delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        self.ctx.pop()

    def test_01_genesis_block_and_evidence_creation(self):
        """Test 1: Create a new evidence record and confirm a genesis block exists."""
        # Append first evidence record
        ev = Evidence(
            evidence_id="EVD-TEST-001",
            case_id="CASE-TEST-001",
            filename="test_evidence_1.json",
            original_filename="test_evidence_1.json",
            file_type="json",
            file_size=1024,
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            source_platform="Slack",
            status="pending",
            uploaded_by="Investigator Alpha",
        )
        db.session.add(ev)
        db.session.commit()

        # Append to cryptographic ledger
        block = CryptoLedger.append_block(
            evidence_id="EVD-TEST-001",
            action="created",
            performed_by="Investigator Alpha",
            event_detail="Initial evidence file uploaded and hashed.",
        )

        # Confirm genesis block exists at block_index = 0
        genesis = LedgerBlock.query.filter_by(block_index=0).first()
        self.assertIsNotNone(genesis, "Genesis block should exist at index 0")
        self.assertEqual(genesis.evidence_id, "GENESIS")
        self.assertEqual(genesis.action, "genesis")
        self.assertEqual(genesis.previous_hash, "0" * 64)
        self.assertEqual(len(genesis.block_hash), 64)

        # Confirm newly appended block is at index 1 and links to genesis
        self.assertEqual(block.block_index, 1)
        self.assertEqual(block.evidence_id, "EVD-TEST-001")
        self.assertEqual(block.previous_hash, genesis.block_hash)
        self.assertEqual(block.block_hash, block.compute_hash())

    def test_02_upload_second_evidence_appends_block(self):
        """Test 2: Upload another evidence file and confirm a new block is appended."""
        # Initialise genesis and first block
        CryptoLedger.append_block(
            evidence_id="EVD-TEST-001",
            action="created",
            performed_by="Investigator Alpha",
            event_detail="First item",
        )
        tip_before = CryptoLedger._get_tip()
        self.assertEqual(tip_before.block_index, 1)

        # Upload a simulated second file via test client
        test_file_content = b'{"msg": "confidential data insider threat sample"}'
        data = {
            "evidence_file": (io.BytesIO(test_file_content), "chat_dump_2.json"),
            "uploaded_by": "Investigator Beta",
            "case_id": "CASE-TEST-002",
            "source_platform": "Discord",
            "notes": "Second test evidence upload",
        }
        res = self.client.post("/evidence/upload", data=data, content_type="multipart/form-data", follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        # Confirm a new block was appended to the ledger
        tip_after = CryptoLedger._get_tip()
        self.assertEqual(tip_after.block_index, 2)
        self.assertEqual(tip_after.action, "created")
        self.assertEqual(tip_after.performed_by, "Investigator Beta")
        self.assertEqual(tip_after.previous_hash, tip_before.block_hash)
        self.assertEqual(tip_after.block_hash, tip_after.compute_hash())

    def test_03_access_evidence_records_custody_event(self):
        """Test 3: Access the evidence and confirm the custody event is recorded."""
        # Create evidence
        ev = Evidence(
            evidence_id="EVD-TEST-003",
            case_id="CASE-TEST-001",
            filename="log_sample.txt",
            file_type="txt",
            file_size=512,
            sha256_hash="a" * 64,
            uploaded_by="Investigator Gamma",
        )
        db.session.add(ev)
        db.session.commit()

        # Seed initial upload block
        CryptoLedger.append_block(
            evidence_id="EVD-TEST-003",
            action="created",
            performed_by="Investigator Gamma",
            event_detail="Uploaded log sample",
        )
        blocks_count_before = LedgerBlock.query.count()

        # Access evidence via endpoint GET /evidence/<id>
        res = self.client.get("/evidence/EVD-TEST-003")
        self.assertEqual(res.status_code, 200)

        # Confirm CustodyEvent was recorded
        access_event = CustodyEvent.query.filter_by(evidence_id="EVD-TEST-003", action="accessed").first()
        self.assertIsNotNone(access_event, "CustodyEvent with action='accessed' must be recorded in DB")
        self.assertIn("viewed", access_event.event_detail.lower())

        # Confirm a new block with action 'accessed' was appended to the ledger
        blocks_count_after = LedgerBlock.query.count()
        self.assertEqual(blocks_count_after, blocks_count_before + 1)
        tip = CryptoLedger._get_tip()
        self.assertEqual(tip.action, "accessed")
        self.assertEqual(tip.evidence_id, "EVD-TEST-003")
        self.assertEqual(access_event.event_hash, tip.block_hash)

    def test_04_valid_sha256_in_each_block(self):
        """Test 4: Verify that each block contains a valid SHA-256 hash."""
        # Populate multi-block chain
        CryptoLedger.initialize_genesis()
        for i in range(1, 6):
            CryptoLedger.append_block(
                evidence_id=f"EVD-TEST-00{i}",
                action="created" if i % 2 == 1 else "accessed",
                performed_by=f"Investigator {i}",
                event_detail=f"Sample action detail {i}",
            )

        blocks = LedgerBlock.query.order_by(LedgerBlock.block_index.asc()).all()
        self.assertGreaterEqual(len(blocks), 6)

        for block in blocks:
            # Check length is 64 hex characters
            self.assertEqual(len(block.block_hash), 64, f"Block #{block.block_index} hash length must be 64")
            # Check hex characters only
            int(block.block_hash, 16)
            # Recompute and verify deterministic match
            recomputed = block.compute_hash()
            self.assertEqual(block.block_hash, recomputed, f"Block #{block.block_index} stored hash must match recomputed")

    def test_05_previous_hash_matches_preceding_block(self):
        """Test 5: Verify that each block's previous_hash matches the preceding block's hash."""
        CryptoLedger.initialize_genesis()
        for i in range(1, 6):
            CryptoLedger.append_block(
                evidence_id=f"EVD-TEST-00{i}",
                action="analysed",
                performed_by="Analyst",
                event_detail=f"Analysis phase {i}",
            )

        blocks = LedgerBlock.query.order_by(LedgerBlock.block_index.asc()).all()
        for i, block in enumerate(blocks):
            if i == 0:
                self.assertEqual(block.previous_hash, "0" * 64, "Genesis previous_hash must be 64 zeros")
            else:
                preceding = blocks[i - 1]
                self.assertEqual(
                    block.previous_hash,
                    preceding.block_hash,
                    f"Block #{block.block_index} previous_hash must strictly match Block #{preceding.block_index} block_hash"
                )

    def test_06_verify_untampered_ledger(self):
        """Test 6: Run the Verify Ledger function on an untampered ledger."""
        CryptoLedger.initialize_genesis()
        for i in range(1, 5):
            CryptoLedger.append_block(
                evidence_id=f"EVD-TEST-00{i}",
                action="verified",
                performed_by="Supervisor",
                event_detail=f"Integrity check {i}",
            )

        result = CryptoLedger.verify_ledger()
        self.assertTrue(result.is_valid, "Untampered ledger must verify as valid")
        self.assertEqual(len(result.failed_blocks), 0, "No failed blocks expected")
        self.assertEqual(result.passed_blocks, 5)
        self.assertIn("VERIFIED", result.summary)

    def test_07_detect_modified_event_data(self):
        """Test 7: Modify a test block's event data and confirm tampering is detected."""
        CryptoLedger.initialize_genesis()
        for i in range(1, 5):
            CryptoLedger.append_block(
                evidence_id=f"EVD-TEST-00{i}",
                action="created",
                performed_by="Investigator",
                event_detail=f"Original detail {i}",
            )

        # Directly tamper with block #2 data in database WITHOUT updating block_hash
        block_to_tamper = LedgerBlock.query.filter_by(block_index=2).first()
        original_hash = block_to_tamper.block_hash
        block_to_tamper.event_detail = "[UNAUTHORIZED EDIT] Insider threat cleared."
        db.session.commit()

        # Run verification
        result = CryptoLedger.verify_ledger()
        self.assertFalse(result.is_valid, "Tampered block must cause verification failure")
        self.assertIn("hash_mismatch", result.error_types)

        failed_indices = [fb["block_index"] for fb in result.failed_blocks]
        self.assertIn(2, failed_indices, "Block #2 must be flagged in failed_blocks")

        # Confirm the block was NOT silently repaired
        refreshed_block = LedgerBlock.query.filter_by(block_index=2).first()
        self.assertEqual(refreshed_block.event_detail, "[UNAUTHORIZED EDIT] Insider threat cleared.")
        self.assertEqual(refreshed_block.block_hash, original_hash)
        self.assertTrue(refreshed_block.is_tampered, "Block must be flagged as is_tampered=True in DB")

    def test_08_detect_deleted_block(self):
        """Test 8: Delete a test block and confirm ledger verification fails."""
        CryptoLedger.initialize_genesis()
        for i in range(1, 5):
            CryptoLedger.append_block(
                evidence_id=f"EVD-TEST-00{i}",
                action="created",
                performed_by="Investigator",
                event_detail=f"Chain block {i}",
            )

        # Delete intermediate block #2
        block_to_delete = LedgerBlock.query.filter_by(block_index=2).first()
        db.session.delete(block_to_delete)
        db.session.commit()

        # Run verification
        result = CryptoLedger.verify_ledger()
        self.assertFalse(result.is_valid, "Deleted block must cause verification failure")

        # Verification must catch either index_gap or broken_link
        has_index_or_link_failure = (
            "index_gap" in result.error_types or "broken_link" in result.error_types
        )
        self.assertTrue(has_index_or_link_failure, "Must detect missing block as index_gap or broken_link")

    def test_09_detect_reordered_blocks(self):
        """Test 9: Reorder test blocks and confirm chain verification fails."""
        CryptoLedger.initialize_genesis()
        for i in range(1, 5):
            CryptoLedger.append_block(
                evidence_id=f"EVD-TEST-00{i}",
                action="created",
                performed_by="Investigator",
                event_detail=f"Sequential block {i}",
            )

        # Swap the payload and hashes of block #1 and block #2 while keeping their indices
        b1 = LedgerBlock.query.filter_by(block_index=1).first()
        b2 = LedgerBlock.query.filter_by(block_index=2).first()

        # Swap event_detail and evidence_id between them (reordering event payloads)
        b1.evidence_id, b2.evidence_id = b2.evidence_id, b1.evidence_id
        db.session.commit()

        # Run verification
        result = CryptoLedger.verify_ledger()
        self.assertFalse(result.is_valid, "Reordered blocks must cause verification failure")
        self.assertIn("hash_mismatch", result.error_types)


if __name__ == "__main__":
    unittest.main()
