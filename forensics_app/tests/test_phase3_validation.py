"""
tests/test_phase3_validation.py
Validation & Test Suite for Phase 3: Forensic Evidence Integrity & Audit Reporting

Uses an isolated temporary SQLite database and temporary files on disk
to guarantee production evidence is never touched.

Covers all 12 Phase 3 forensic validation scenarios:
  1. Unmodified evidence re-verification returning PASS and updating status.
  2. Modified evidence re-verification returning FAIL, updating status to flagged, and appending flagged block.
  3. Missing evidence file handling (returning FAIL gracefully when file is deleted from disk).
  4. Identical file comparison returning PASS and zero byte differences.
  5. Different file comparison returning FAIL and non-zero differences.
  6. Custody timeline sequencing showing correct chronological order and blockchain block correlation.
  7. Individual evidence JSON export containing valid schema and data.
  8. Individual evidence CSV export containing valid headers and records.
  9. Full system JSON and CSV audit log exports.
 10. PDF report generation creating a valid non-empty PDF file with %PDF header and correct report ID.
 11. Database relationship integrity between Evidence, CustodyEvent, and LedgerBlock and reboot persistence.
 12. Ledger tampering detection confirming that tampering with previous blocks breaks chain verification.
"""
import csv
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app, db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.file_utils import compute_sha256
from app.utils.forensics import (
    verify_evidence_file_integrity,
    compare_evidence_files,
    export_audit_log_json,
    export_audit_log_csv,
    generate_forensic_pdf_report,
)


class Phase3ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Create temporary isolated directory for test database & files
        cls.test_dir = tempfile.mkdtemp(prefix="phase3_forensics_test_")
        cls.test_db_path = Path(cls.test_dir) / "test_phase3.db"
        cls.test_upload_dir = Path(cls.test_dir) / "uploads"
        cls.test_upload_dir.mkdir(parents=True, exist_ok=True)

        os.environ["DATABASE_URL"] = f"sqlite:///{cls.test_db_path}"
        os.environ["FLASK_ENV"] = "testing"

        cls.app = create_app("testing")
        cls.app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{cls.test_db_path}"
        cls.app.config["UPLOAD_FOLDER"] = cls.test_upload_dir
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        # Cleanup temporary directory and files
        with cls.app.app_context():
            db.session.remove()
            db.drop_all()
        shutil.rmtree(cls.test_dir, ignore_errors=True)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        LedgerBlock.query.delete()
        CustodyEvent.query.delete()
        Evidence.query.delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        self.ctx.pop()

    def _create_sample_file(self, filename: str, content: bytes) -> tuple[str, str]:
        """Helper to create an on-disk evidence sample and compute its hash."""
        dest = self.test_upload_dir / filename
        with open(dest, "wb") as f:
            f.write(content)
        sha256_hash = compute_sha256(str(dest))
        return str(dest), sha256_hash

    # -----------------------------------------------------------------------
    # Test 1: Evidence SHA-256 Re-Verification (PASS on unaltered file)
    # -----------------------------------------------------------------------
    def test_01_evidence_sha256_reverification_pass(self):
        """Test 1: Verify intact evidence file returns PASS and updates ledger."""
        raw_bytes = b"Authentic Corporate Telegram Chat Export Log 2026"
        file_path, file_hash = self._create_sample_file("chat_telegram_01.txt", raw_bytes)

        ev = Evidence(
            evidence_id="EVD-P3-001",
            case_id="CASE-2026-INS-001",
            filename="chat_telegram_01.txt",
            original_filename="chat_telegram_01.txt",
            file_type="txt",
            file_size=len(raw_bytes),
            sha256_hash=file_hash,
            storage_path=file_path,
            source_platform="Telegram",
            status="pending",
            uploaded_by="Lead Investigator",
        )
        db.session.add(ev)
        db.session.commit()

        # Seed initial genesis and upload block
        CryptoLedger.append_block(
            evidence_id=ev.evidence_id,
            action="created",
            performed_by=ev.uploaded_by,
            event_detail="Initial upload",
        )

        # Run integrity verification
        result = verify_evidence_file_integrity(ev, actor="Automated Audit Bot")

        self.assertEqual(result["status"], "PASS", "Intact file must return PASS")
        self.assertTrue(result["is_match"], "Hashes must match")
        self.assertEqual(result["current_hash"], file_hash)
        self.assertEqual(ev.status, "verified", "Evidence status must be updated to verified")

        # Verify a new verified block was sealed in the ledger
        latest_block = CryptoLedger._get_tip()
        self.assertEqual(latest_block.action, "verified")
        self.assertEqual(latest_block.evidence_id, "EVD-P3-001")

    # -----------------------------------------------------------------------
    # Test 2: Evidence SHA-256 Re-Verification (FAIL on tampered file)
    # -----------------------------------------------------------------------
    def test_02_evidence_sha256_reverification_fail_on_tamper(self):
        """Test 2: Verify modified evidence file on disk returns FAIL and flags status."""
        raw_bytes = b"Original Corporate Financial Ledger 2026"
        file_path, file_hash = self._create_sample_file("financial_ledger.csv", raw_bytes)

        ev = Evidence(
            evidence_id="EVD-P3-002",
            case_id="CASE-2026-INS-002",
            filename="financial_ledger.csv",
            original_filename="financial_ledger.csv",
            file_type="csv",
            file_size=len(raw_bytes),
            sha256_hash=file_hash,
            storage_path=file_path,
            source_platform="Corporate Server",
            status="verified",
            uploaded_by="Investigator Delta",
        )
        db.session.add(ev)
        db.session.commit()

        CryptoLedger.append_block(
            evidence_id=ev.evidence_id,
            action="created",
            performed_by=ev.uploaded_by,
            event_detail="Initial upload",
        )

        # Tamper with the file on disk: alter a single byte
        with open(file_path, "wb") as f:
            f.write(b"Tampered Corporate Financial Ledger 2026")

        # Run integrity verification
        result = verify_evidence_file_integrity(ev, actor="Audit Bot")

        self.assertEqual(result["status"], "FAIL", "Tampered file must return FAIL")
        self.assertFalse(result["is_match"], "Hashes must NOT match")
        self.assertNotEqual(result["current_hash"], file_hash)
        self.assertEqual(ev.status, "flagged", "Evidence status must be updated to flagged")

        # Verify flagged event recorded in custody and ledger
        latest_block = CryptoLedger._get_tip()
        self.assertEqual(latest_block.action, "flagged")
        self.assertIn("FAILED", latest_block.event_detail)

    # -----------------------------------------------------------------------
    # Test 3: Missing Evidence File Handling (FAIL gracefully)
    # -----------------------------------------------------------------------
    def test_03_missing_evidence_file_handling(self):
        """Test 3: Missing evidence file on disk returns FAIL, flags status, and logs event gracefully."""
        missing_path = str(self.test_upload_dir / "non_existent_file_xyz.bin")

        ev = Evidence(
            evidence_id="EVD-P3-003",
            case_id="CASE-2026-INS-003",
            filename="non_existent_file_xyz.bin",
            original_filename="non_existent_file_xyz.bin",
            file_type="bin",
            file_size=1024,
            sha256_hash="e" * 64,
            storage_path=missing_path,
            source_platform="Signal",
            status="pending",
            uploaded_by="Examiner Alpha",
        )
        db.session.add(ev)
        db.session.commit()

        result = verify_evidence_file_integrity(ev, actor="Forensics Auditor")

        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(result["is_match"])
        self.assertIsNone(result["current_hash"])
        self.assertIn("not found on disk", result["message"])
        self.assertEqual(ev.status, "flagged")

        # Check custody event and ledger block
        latest_block = CryptoLedger._get_tip()
        self.assertIsNotNone(latest_block)
        self.assertEqual(latest_block.action, "flagged")
        self.assertIn("missing", latest_block.event_detail.lower())

    # -----------------------------------------------------------------------
    # Test 4: Original vs Candidate File Comparison (PASS - Identical)
    # -----------------------------------------------------------------------
    def test_04_original_vs_candidate_file_comparison_pass(self):
        """Test 4: Comparative analysis between baseline and identical candidate returns PASS."""
        content = b"Candidate file matching original data byte-for-byte."
        file_path, file_hash = self._create_sample_file("baseline_data.json", content)

        ev = Evidence(
            evidence_id="EVD-P3-004",
            case_id="CASE-2026-INS-004",
            filename="baseline_data.json",
            file_type="json",
            file_size=len(content),
            sha256_hash=file_hash,
            storage_path=file_path,
            uploaded_by="Investigator",
        )
        db.session.add(ev)
        db.session.commit()

        candidate_stream = io.BytesIO(content)
        comp = compare_evidence_files(ev, candidate_file_stream=candidate_stream, candidate_filename="candidate.json")

        self.assertEqual(comp["status"], "PASS")
        self.assertTrue(comp["is_identical"])
        self.assertEqual(comp["size_difference"], 0)
        self.assertEqual(comp["candidate_hash"], ev.sha256_hash)

    # -----------------------------------------------------------------------
    # Test 5: Original vs Candidate File Comparison (FAIL - Modified)
    # -----------------------------------------------------------------------
    def test_05_original_vs_candidate_file_comparison_fail(self):
        """Test 5: Comparative analysis between baseline and modified candidate returns FAIL."""
        orig_content = b"Original baseline data"
        cand_content = b"Modified candidate data with extra payload bytes appended"
        file_path, file_hash = self._create_sample_file("orig.json", orig_content)

        ev = Evidence(
            evidence_id="EVD-P3-005",
            case_id="CASE-2026-INS-005",
            filename="orig.json",
            file_type="json",
            file_size=len(orig_content),
            sha256_hash=file_hash,
            storage_path=file_path,
            uploaded_by="Investigator",
        )
        db.session.add(ev)
        db.session.commit()

        candidate_stream = io.BytesIO(cand_content)
        comp = compare_evidence_files(ev, candidate_file_stream=candidate_stream, candidate_filename="modified.json")

        self.assertEqual(comp["status"], "FAIL")
        self.assertFalse(comp["is_identical"])
        self.assertNotEqual(comp["candidate_hash"], ev.sha256_hash)
        self.assertEqual(comp["size_difference"], len(cand_content) - len(orig_content))

    # -----------------------------------------------------------------------
    # Test 6: Custody Timeline Chronological Integrity
    # -----------------------------------------------------------------------
    def test_06_custody_timeline_and_ledger_correlation(self):
        """Test 6: Verify custody events and ledger blocks correlate and sequence properly."""
        ev = Evidence(
            evidence_id="EVD-P3-006",
            case_id="CASE-2026-INS-006",
            filename="timeline_sample.txt",
            file_type="txt",
            file_size=256,
            sha256_hash="f" * 64,
            uploaded_by="Analyst",
        )
        db.session.add(ev)
        db.session.commit()

        for action in ["created", "accessed", "verified"]:
            ce = CustodyEvent(
                evidence_id=ev.evidence_id,
                action=action,
                performed_by="Analyst",
                event_detail=f"Action {action} performed",
                event_timestamp=datetime.utcnow(),
            )
            db.session.add(ce)
            db.session.commit()

            CryptoLedger.append_block(
                evidence_id=ev.evidence_id,
                action=action,
                performed_by="Analyst",
                event_detail=f"Action {action} sealed",
                custody_event_id=ce.id,
            )

        events = CustodyEvent.query.filter_by(evidence_id=ev.evidence_id).order_by(CustodyEvent.id.asc()).all()
        blocks = LedgerBlock.query.filter_by(evidence_id=ev.evidence_id).order_by(LedgerBlock.block_index.asc()).all()

        self.assertEqual(len(events), 3)
        self.assertEqual(len(blocks), 3)
        self.assertEqual([e.action for e in events], ["created", "accessed", "verified"])
        self.assertEqual([b.action for b in blocks], ["created", "accessed", "verified"])
        self.assertEqual(ev.custody_events.count(), 3)
        self.assertEqual(ev.ledger_blocks.count(), 3)

    # -----------------------------------------------------------------------
    # Test 7: Individual Evidence JSON Export
    # -----------------------------------------------------------------------
    def test_07_individual_evidence_json_export(self):
        """Test 7: Verify individual evidence JSON export contains valid schema and data."""
        CryptoLedger.initialize_genesis()
        CryptoLedger.append_block(
            evidence_id="EVD-P3-007",
            action="created",
            performed_by="Examiner",
            event_detail="Audit JSON Test",
        )

        json_str = export_audit_log_json(evidence_id="EVD-P3-007")
        parsed = json.loads(json_str)

        self.assertIn("cryptographic_ledger", parsed)
        self.assertIn("custody_events", parsed)
        self.assertEqual(parsed["cryptographic_ledger"]["total_blocks"], 1)
        self.assertEqual(parsed["cryptographic_ledger"]["blocks"][0]["evidence_id"], "EVD-P3-007")

    # -----------------------------------------------------------------------
    # Test 8: Individual Evidence CSV Export
    # -----------------------------------------------------------------------
    def test_08_individual_evidence_csv_export(self):
        """Test 8: Verify individual evidence CSV export contains standard headers and valid records."""
        CryptoLedger.initialize_genesis()
        CryptoLedger.append_block(
            evidence_id="EVD-P3-008",
            action="analysed",
            performed_by="Examiner",
            event_detail="Audit CSV Test",
        )

        csv_str = export_audit_log_csv(evidence_id="EVD-P3-008")
        reader = list(csv.reader(io.StringIO(csv_str)))

        expected_headers = [
            "record_type", "record_id", "evidence_id", "timestamp_utc",
            "action", "performed_by", "event_detail", "block_hash",
            "previous_hash", "tamper_flag"
        ]
        self.assertEqual(reader[0], expected_headers)

        data_rows = reader[1:]
        self.assertEqual(len(data_rows), 1)
        self.assertEqual(data_rows[0][0], "LEDGER_BLOCK")
        self.assertEqual(data_rows[0][2], "EVD-P3-008")
        self.assertEqual(data_rows[0][4], "analysed")
        self.assertEqual(data_rows[0][9], "INTACT")

    # -----------------------------------------------------------------------
    # Test 9: Full System JSON & CSV Audit Exports
    # -----------------------------------------------------------------------
    def test_09_full_system_json_and_csv_audit_exports(self):
        """Test 9: Verify full system audit exports in JSON and CSV cover multiple evidence items."""
        CryptoLedger.initialize_genesis()
        CryptoLedger.append_block(
            evidence_id="EVD-P3-SYS-A",
            action="created",
            performed_by="Agent A",
            event_detail="System audit event A",
        )
        CryptoLedger.append_block(
            evidence_id="EVD-P3-SYS-B",
            action="verified",
            performed_by="Agent B",
            event_detail="System audit event B",
        )

        # Full system JSON export (evidence_id=None)
        sys_json = export_audit_log_json(evidence_id=None)
        parsed_json = json.loads(sys_json)
        self.assertGreaterEqual(parsed_json["cryptographic_ledger"]["total_blocks"], 2)

        # Full system CSV export (evidence_id=None)
        sys_csv = export_audit_log_csv(evidence_id=None)
        csv_rows = list(csv.reader(io.StringIO(sys_csv)))
        self.assertGreaterEqual(len(csv_rows), 3) # Header + at least 2 data rows

        # Test reports HTTP endpoints
        res_json = self.client.get("/reports/audit/json")
        self.assertEqual(res_json.status_code, 200)
        self.assertEqual(res_json.content_type, "application/json")

        res_csv = self.client.get("/reports/audit/csv")
        self.assertEqual(res_csv.status_code, 200)
        self.assertIn("text/csv", res_csv.content_type)

    # -----------------------------------------------------------------------
    # Test 10: Forensic Integrity Report Generation (PDF via ReportLab)
    # -----------------------------------------------------------------------
    def test_10_pdf_report_generation(self):
        """Test 10: Verify PDF generation produces non-empty, valid PDF bytes with report ID."""
        ev = Evidence(
            evidence_id="EVD-P3-010",
            case_id="CASE-2026-INS-010",
            filename="evidence_doc.pdf",
            file_type="pdf",
            file_size=2048,
            sha256_hash="a" * 64,
            status="verified",
            uploaded_by="Lead Forensics Examiner",
        )
        db.session.add(ev)
        db.session.commit()

        CryptoLedger.initialize_genesis()
        CryptoLedger.append_block(
            evidence_id=ev.evidence_id,
            action="verified",
            performed_by="Lead Forensics Examiner",
            event_detail="Signed integrity audit",
        )

        pdf_bytes = generate_forensic_pdf_report(ev)
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"), "Report must start with standard PDF header %PDF")
        self.assertGreater(len(pdf_bytes), 1000, "PDF should contain substantial content")

        # Test download endpoint via test client
        res = self.client.get(f"/evidence/{ev.evidence_id}/report/pdf")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.content_type, "application/pdf")
        self.assertTrue(res.data.startswith(b"%PDF"))

    # -----------------------------------------------------------------------
    # Test 11: Application Restart Persistence & Relational Integrity
    # -----------------------------------------------------------------------
    def test_11_database_relationships_and_restart_persistence(self):
        """Test 11: Verify relational navigation and persistence across application reboots."""
        ev = Evidence(
            evidence_id="EVD-P3-011",
            case_id="CASE-2026-INS-011",
            filename="persistence_test.log",
            file_type="log",
            file_size=1024,
            sha256_hash="9" * 64,
            uploaded_by="Examiner",
        )
        db.session.add(ev)
        db.session.commit()

        ce = CustodyEvent(
            evidence_id=ev.evidence_id,
            action="created",
            performed_by="Examiner",
            event_detail="Persistence event",
            event_timestamp=datetime.utcnow(),
        )
        db.session.add(ce)
        db.session.commit()

        CryptoLedger.initialize_genesis()
        block = CryptoLedger.append_block(
            evidence_id=ev.evidence_id,
            action="created",
            performed_by="Examiner",
            event_detail="Persistence block",
            custody_event_id=ce.id,
        )

        self.assertEqual(ev.custody_events.first().id, ce.id)
        self.assertEqual(ev.ledger_blocks.first().block_index, block.block_index)
        self.assertEqual(ce.evidence_item.evidence_id, ev.evidence_id)

        initial_res = CryptoLedger.verify_ledger()
        self.assertTrue(initial_res.is_valid)

        # Simulate full app reboot: close sessions and dispose engine
        db.session.remove()
        db.engine.dispose()

        new_app = create_app("testing", test_config={"SQLALCHEMY_DATABASE_URI": f"sqlite:///{self.test_db_path}"})
        with new_app.app_context():
            reboot_res = CryptoLedger.verify_ledger()
            self.assertTrue(reboot_res.is_valid, "Ledger integrity must remain intact after app reboot")
            self.assertEqual(reboot_res.total_blocks, initial_res.total_blocks)

    # -----------------------------------------------------------------------
    # Test 12: Ledger Tampering Detection
    # -----------------------------------------------------------------------
    def test_12_ledger_tampering_detection(self):
        """Test 12: Verify that tampering with previous block data or hash invalidates ledger verification."""
        CryptoLedger.initialize_genesis()
        b1 = CryptoLedger.append_block(
            evidence_id="EVD-P3-012A",
            action="created",
            performed_by="Examiner",
            event_detail="Block 1 Original",
        )
        b2 = CryptoLedger.append_block(
            evidence_id="EVD-P3-012B",
            action="verified",
            performed_by="Examiner",
            event_detail="Block 2 Original",
        )

        # Baseline ledger must be valid
        res_before = CryptoLedger.verify_ledger()
        self.assertTrue(res_before.is_valid)

        # Direct database tampering: alter payload of block 1 without recalculating hash
        tampered_block = LedgerBlock.query.filter_by(block_index=b1.block_index).first()
        tampered_block.event_detail = "TAMPERED PAYLOAD"
        db.session.commit()

        # Ledger verification MUST now detect failure
        res_after = CryptoLedger.verify_ledger()
        self.assertFalse(res_after.is_valid, "Ledger verification must fail when block data is modified")
        self.assertGreaterEqual(len(res_after.failed_blocks), 1)
        self.assertEqual(res_after.failed_blocks[0]["block_index"], b1.block_index)
        self.assertIn("hash_mismatch", res_after.error_types)


if __name__ == "__main__":
    unittest.main()
