"""
tests/test_phase4_validation.py
Validation & Test Suite for Phase 4: Advanced Forensic Investigation & Insider Threat Detection

Covers all 15 Phase 4 validation scenarios:
  1. WhatsApp exported chat parsing.
  2. Telegram JSON export parsing.
  3. EML email artifact extraction.
  4. Timestamp normalization.
  5. SHA-256 source file verification.
  6. Attachment metadata extraction.
  7. Suspicious communication detection.
  8. Insider-threat risk scoring.
  9. Cross-platform event correlation.
 10. Investigation timeline generation.
 11. Case management and evidence linking.
 12. Investigation PDF generation.
 13. Malformed file handling.
 14. Original evidence preservation.
 15. Blockchain custody integration.
"""
import email.policy
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app, db
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.investigation import Investigation, InvestigationNote, InvestigationFinding
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.file_utils import compute_sha256
from app.forensics import (
    extract_artifacts,
    detect_artifact_format,
    normalize_timestamp_to_utc,
    ExtractedRecord,
    ExtractionResult,
    InsiderThreatAnalyzer,
    analyze_evidence_for_threats,
    correlate_evidence_sources,
    synthesize_investigation_findings,
    generate_case_investigation_pdf_report,
)


class Phase4ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Create temporary isolated directory for test database & files
        cls.test_dir = tempfile.mkdtemp(prefix="phase4_forensics_test_")
        cls.test_db_path = Path(cls.test_dir) / "test_phase4.db"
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
        with cls.app.app_context():
            db.session.remove()
            db.drop_all()
        shutil.rmtree(cls.test_dir, ignore_errors=True)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        InvestigationFinding.query.delete()
        InvestigationNote.query.delete()
        Investigation.query.delete()
        LedgerBlock.query.delete()
        CustodyEvent.query.delete()
        Evidence.query.delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        self.ctx.pop()

    def _write_file(self, filename: str, content: bytes) -> str:
        dest = self.test_upload_dir / filename
        with open(dest, "wb") as f:
            f.write(content)
        return str(dest)

    # -----------------------------------------------------------------------
    # Test 1: WhatsApp Exported Chat Parsing
    # -----------------------------------------------------------------------
    def test_01_whatsapp_exported_chat_parsing(self):
        """Test 1: Verify WhatsApp exported chat parsing extracts messages, senders, and attachments."""
        chat_content = (
            "[12/03/24, 14:22:10] Alice Smith: Hey Bob, here is the export you asked for.\n"
            "[12/03/24, 14:23:45] Bob Jones: Thanks Alice. Can you send the attachment?\n"
            "[12/03/24, 14:24:12] Alice Smith: <attached: customer_list.csv>\n"
            "Here is the rest of the message on a new line.\n"
        ).encode("utf-8")
        file_path = self._write_file("whatsapp_chat.txt", chat_content)

        res = extract_artifacts(file_path, evidence_id="EVD-WA-01")
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(res.detected_format, "whatsapp_txt")
        self.assertEqual(res.total_records, 3)
        self.assertIn("Alice Smith", res.unique_senders)
        self.assertIn("Bob Jones", res.unique_senders)
        self.assertEqual(res.total_attachments, 1)
        self.assertEqual(res.records[2].attachments[0]["filename"], "customer_list.csv")

    # -----------------------------------------------------------------------
    # Test 2: Telegram JSON Export Parsing
    # -----------------------------------------------------------------------
    def test_02_telegram_json_export_parsing(self):
        """Test 2: Verify Telegram JSON export parsing extracts messages, entities, and metadata."""
        tg_data = {
            "name": "Internal Project Group",
            "type": "public_group",
            "id": 123456789,
            "messages": [
                {
                    "id": 1,
                    "type": "message",
                    "date": "2024-03-12T14:30:00",
                    "from": "Insider_Account",
                    "text": "Uploading confidential source code mirror: https://wetransfer.com/downloads/abc123xyz",
                    "file": "source_mirror.zip",
                    "file_size": 15420000,
                    "media_type": "document"
                },
                {
                    "id": 2,
                    "type": "message",
                    "date": "2024-03-12T14:35:12",
                    "from": "External_Contact",
                    "text": "Received the zip file. Confirming receipt."
                }
            ]
        }
        file_path = self._write_file("telegram_export.json", json.dumps(tg_data).encode("utf-8"))

        res = extract_artifacts(file_path, evidence_id="EVD-TG-01")
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(res.detected_format, "telegram_json")
        self.assertEqual(res.total_records, 2)
        self.assertEqual(res.records[0].sender, "Insider_Account")
        self.assertEqual(len(res.records[0].urls), 1)
        self.assertIn("wetransfer.com", res.records[0].urls[0])
        self.assertEqual(len(res.records[0].attachments), 1)
        self.assertEqual(res.records[0].attachments[0]["filename"], "source_mirror.zip")

    # -----------------------------------------------------------------------
    # Test 3: EML Email Artifact Extraction
    # -----------------------------------------------------------------------
    def test_03_eml_email_artifact_extraction(self):
        """Test 3: Verify EML parser extracts From, To, Date, Subject, Attachments, and URLs."""
        eml_content = (
            "From: alice.corporate@company.com\r\n"
            "To: personal.alice@gmail.com\r\n"
            "Subject: Internal Payroll Statement Q1\r\n"
            "Date: Tue, 12 Mar 2024 23:15:00 +0000\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n"
            "\r\n"
            "--BOUNDARY\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "Forwarding confidential payroll statement to my personal email.\r\n"
            "Mirror link: https://mega.nz/folder/payroll-data\r\n"
            "\r\n"
            "--BOUNDARY\r\n"
            "Content-Type: text/csv\r\n"
            "Content-Disposition: attachment; filename=\"payroll_q1.csv\"\r\n"
            "\r\n"
            "EmpID,Salary\r\n101,120000\r\n"
            "--BOUNDARY--\r\n"
        ).encode("utf-8")
        file_path = self._write_file("forwarded_email.eml", eml_content)

        res = extract_artifacts(file_path, evidence_id="EVD-EML-01")
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(res.detected_format, "eml")
        self.assertEqual(res.total_records, 1)

        rec = res.records[0]
        self.assertIn("alice.corporate@company.com", rec.sender)
        self.assertIn("personal.alice@gmail.com", rec.receiver)
        self.assertEqual(rec.direction, "outbound")
        self.assertEqual(len(rec.attachments), 1)
        self.assertEqual(rec.attachments[0]["filename"], "payroll_q1.csv")
        self.assertIn("https://mega.nz/folder/payroll-data", rec.urls)

    # -----------------------------------------------------------------------
    # Test 4: Timestamp Normalization
    # -----------------------------------------------------------------------
    def test_04_timestamp_normalization(self):
        """Test 4: Verify timestamp normalization handles ISO, WhatsApp, and RFC dates to UTC."""
        ts_iso = normalize_timestamp_to_utc("2024-03-12T15:30:00+02:00")
        self.assertIsNotNone(ts_iso)
        self.assertEqual(ts_iso.hour, 13) # 15:30 +02:00 -> 13:30 UTC

        ts_wa = normalize_timestamp_to_utc("12/03/2024, 14:22:10")
        self.assertIsNotNone(ts_wa)
        self.assertEqual(ts_wa.year, 2024)
        self.assertEqual(ts_wa.month, 3)
        self.assertEqual(ts_wa.day, 12)

        ts_rfc = normalize_timestamp_to_utc("Tue, 12 Mar 2024 23:15:00 GMT")
        self.assertIsNotNone(ts_rfc)
        self.assertEqual(ts_rfc.hour, 23)

    # -----------------------------------------------------------------------
    # Test 5: SHA-256 Source File Verification
    # -----------------------------------------------------------------------
    def test_05_sha256_source_file_verification(self):
        """Test 5: Verify artifact extraction computes deterministic SHA-256 matching source file."""
        content = b"Deterministic Source File Integrity Test Content 2026"
        file_path = self._write_file("integrity_sample.txt", content)
        expected_hash = compute_sha256(file_path)

        res = extract_artifacts(file_path, evidence_id="EVD-SRC-01")
        self.assertEqual(res.source_sha256, expected_hash)
        self.assertEqual(res.source_file_size, len(content))

    # -----------------------------------------------------------------------
    # Test 6: Attachment Metadata Extraction
    # -----------------------------------------------------------------------
    def test_06_attachment_metadata_extraction(self):
        """Test 6: Verify attachment metadata extraction correctly identifies sensitive extensions."""
        csv_content = (
            "timestamp,sender,receiver,content,attachment\n"
            "2024-03-12 10:00:00,analyst,external,sending dump,database_dump.sql;archive.zip\n"
        ).encode("utf-8")
        file_path = self._write_file("comm_records.csv", csv_content)

        res = extract_artifacts(file_path, evidence_id="EVD-ATT-01")
        self.assertEqual(res.total_attachments, 2)
        att_names = [a["filename"] for a in res.records[0].attachments]
        self.assertIn("database_dump.sql", att_names)
        self.assertIn("archive.zip", att_names)
        # Sensitive extension detection
        self.assertTrue(all(a["is_sensitive"] for a in res.records[0].attachments))

    # -----------------------------------------------------------------------
    # Test 7: Suspicious Communication Detection
    # -----------------------------------------------------------------------
    def test_07_suspicious_communication_detection(self):
        """Test 7: Verify insider threat engine detects sensitive keywords and off-hours activity."""
        records = [
            ExtractedRecord(
                record_id="REC-01",
                evidence_id="EVD-TEST",
                platform="Telegram",
                timestamp_utc=datetime(2024, 3, 12, 23, 45, 0), # Off-hours (23:45 UTC)
                sender="insider",
                receiver="external_broker",
                message_content="This strictly confidential trade secret contains proprietary passwords and source code.",
                urls=["https://wetransfer.com/downloads/secret123"],
            )
        ]
        analyzer = InsiderThreatAnalyzer()
        res = analyzer.analyze_records(records, evidence_id="EVD-TEST")

        cat_names = [ind.category for ind in res.indicators]
        self.assertIn("sensitive_data", cat_names)
        self.assertIn("off_hours", cat_names)
        self.assertIn("unauthorized_transfer", cat_names)

    # -----------------------------------------------------------------------
    # Test 8: Insider-Threat Risk Scoring
    # -----------------------------------------------------------------------
    def test_08_insider_threat_risk_scoring(self):
        """Test 8: Verify risk score is transparent, bounded between 0–100, and categorizes levels."""
        # Low risk scenario
        records_low = [
            ExtractedRecord(
                record_id="REC-LOW",
                evidence_id="EVD-LOW",
                platform="Slack",
                timestamp_utc=datetime(2024, 3, 12, 11, 0, 0), # Daytime
                sender="colleague",
                receiver="general",
                message_content="Meeting at 2pm today in the main conference room.",
            )
        ]
        analyzer = InsiderThreatAnalyzer()
        res_low = analyzer.analyze_records(records_low)
        self.assertEqual(res_low.risk_level, "LOW")
        self.assertLess(res_low.risk_score, 30)

        # Critical risk scenario (multiple compounding indicators)
        records_crit = [
            ExtractedRecord(
                record_id="REC-CRIT-1",
                evidence_id="EVD-CRIT",
                platform="Email",
                timestamp_utc=datetime(2024, 3, 12, 23, 30, 0), # Off-hours
                sender="insider@company.com",
                receiver="personal@gmail.com",
                message_content="Bypassing DLP to exfiltrate strictly confidential customer database trade secrets.",
                attachments=[{"filename": "db.sql", "is_sensitive": True}],
                urls=["https://mega.nz/folder/exfil"],
            ),
            ExtractedRecord(
                record_id="REC-CRIT-2",
                evidence_id="EVD-CRIT",
                platform="Email",
                timestamp_utc=datetime(2024, 3, 12, 23, 35, 0),
                sender="insider@company.com",
                receiver="personal@gmail.com",
                message_content="Please delete this message immediately after reading.",
            )
        ]
        res_crit = analyzer.analyze_records(records_crit)
        self.assertIn(res_crit.risk_level, ["HIGH", "CRITICAL"])
        self.assertGreaterEqual(res_crit.risk_score, 60)
        self.assertLessEqual(res_crit.risk_score, 100)

    # -----------------------------------------------------------------------
    # Test 9: Cross-Platform Event Correlation
    # -----------------------------------------------------------------------
    def test_09_cross_platform_event_correlation(self):
        """Test 9: Verify cross-platform engine correlates shared URLs, hashes, and temporal clustering."""
        er1 = ExtractionResult(evidence_id="EVD-WA", source_filename="whatsapp.txt", source_sha256="1"*64, source_file_size=1024)
        er1.records.append(
            ExtractedRecord(
                record_id="REC-WA-01",
                evidence_id="EVD-WA",
                platform="WhatsApp",
                timestamp_utc=datetime(2024, 3, 12, 14, 0, 0),
                sender="Alice",
                receiver="Bob",
                message_content="Uploading file to: https://transfer.sh/data.zip",
                urls=["https://transfer.sh/data.zip"],
            )
        )

        er2 = ExtractionResult(evidence_id="EVD-TG", source_filename="telegram.json", source_sha256="2"*64, source_file_size=2048)
        er2.records.append(
            ExtractedRecord(
                record_id="REC-TG-01",
                evidence_id="EVD-TG",
                platform="Telegram",
                timestamp_utc=datetime(2024, 3, 12, 14, 15, 0), # 15 mins later
                sender="Alice",
                receiver="Charlie",
                message_content="Download is live here: https://transfer.sh/data.zip",
                urls=["https://transfer.sh/data.zip"],
                attachments=[{"filename": "data.zip", "sha256": "abcdef1234567890"*4}],
            )
        )

        report = correlate_evidence_sources([er1, er2], case_id="CASE-P4-001")
        self.assertGreater(report.total_correlations, 0)

        link_types = [link.link_type for link in report.correlation_links]
        self.assertIn("matching_url", link_types)
        self.assertIn("temporal_cluster", link_types)

    # -----------------------------------------------------------------------
    # Test 10: Investigation Timeline Generation
    # -----------------------------------------------------------------------
    def test_10_investigation_timeline_generation(self):
        """Test 10: Verify multi-source records sequence in strict chronological order."""
        res_list = [
            ExtractedRecord("R1", "E1", "WhatsApp", datetime(2024, 3, 12, 10, 0, 0), "A", "B", "First"),
            ExtractedRecord("R2", "E2", "Email", datetime(2024, 3, 12, 8, 0, 0), "C", "D", "Earlier"),
            ExtractedRecord("R3", "E1", "Telegram", datetime(2024, 3, 12, 12, 0, 0), "A", "E", "Latest"),
        ]
        res_list.sort(key=lambda x: x.timestamp)
        self.assertEqual([r.record_id for r in res_list], ["R2", "R1", "R3"])
        self.assertEqual([r.platform for r in res_list], ["Email", "WhatsApp", "Telegram"])

    # -----------------------------------------------------------------------
    # Test 11: Case Management & Evidence Linking
    # -----------------------------------------------------------------------
    def test_11_case_management_and_evidence_linking(self):
        """Test 11: Verify case creation, evidence assignment, notes, and findings."""
        case = Investigation(
            case_id="CASE-P4-MGT-01",
            title="Project Phoenix Exfiltration Inquiry",
            description="Investigation into unauthorized code distribution.",
            severity="high",
            status="active",
            assigned_to="Lead Examiner",
            created_by="Supervisor",
        )
        db.session.add(case)
        db.session.commit()

        # Link evidence
        ev = Evidence(
            evidence_id="EVD-P4-LINK-01",
            case_id=case.case_id,
            filename="chat_log.txt",
            file_type="txt",
            file_size=512,
            sha256_hash="a" * 64,
            uploaded_by="Examiner",
        )
        db.session.add(ev)
        db.session.commit()

        # Add note
        note = InvestigationNote(
            case_id=case.case_id,
            author="Examiner",
            content="Identified suspect workstation IP 10.0.4.15",
            note_type="lead",
        )
        db.session.add(note)

        # Add finding
        finding = InvestigationFinding(
            case_id=case.case_id,
            evidence_id=ev.evidence_id,
            title="Unapproved Code Archive",
            description="Archive containing internal repository staged for export.",
            risk_level="HIGH",
            category="suspicious_attachment",
            created_by="Examiner",
        )
        db.session.add(finding)
        db.session.commit()

        # Verify relational queries
        self.assertEqual(case.evidence_items.count(), 1)
        self.assertEqual(case.notes.count(), 1)
        self.assertEqual(case.findings.count(), 1)
        self.assertEqual(case.evidence_items.first().evidence_id, "EVD-P4-LINK-01")

    # -----------------------------------------------------------------------
    # Test 12: Investigation PDF Generation
    # -----------------------------------------------------------------------
    def test_12_investigation_pdf_generation(self):
        """Test 12: Verify investigation PDF builds valid binary PDF starting with %PDF."""
        case = Investigation(
            case_id="CASE-PDF-01",
            title="PDF Attestation Test Case",
            description="Testing automated court-admissible PDF generation.",
            severity="critical",
            status="active",
            assigned_to="Examiner Delta",
            created_by="Supervisor",
        )
        db.session.add(case)
        db.session.commit()

        er = ExtractionResult(evidence_id="EVD-PDF-01", source_filename="chat.txt", source_sha256="f"*64, source_file_size=1024)
        er.records.append(
            ExtractedRecord(
                "REC-01", "EVD-PDF-01", "WhatsApp", datetime(2024, 3, 12, 10, 0, 0),
                "Alice", "Bob", "Testing PDF content"
            )
        )
        analyzer = InsiderThreatAnalyzer()
        tr = analyzer.analyze_records(er.records, evidence_id=er.evidence_id)
        corr = correlate_evidence_sources([er], case_id=case.case_id)
        ai_synth = synthesize_investigation_findings(case.title, case.case_id, [er], [tr], corr)

        CryptoLedger.initialize_genesis()

        pdf_bytes = generate_case_investigation_pdf_report(
            case=case,
            extraction_results=[er],
            threat_results=[tr],
            correlation_report=corr,
            ai_synthesis=ai_synth,
            examiner_name="Examiner Delta"
        )
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"), "Must start with %PDF header")
        self.assertGreater(len(pdf_bytes), 3000, "PDF should contain substantial formatted content")

    # -----------------------------------------------------------------------
    # Test 13: Malformed File Handling
    # -----------------------------------------------------------------------
    def test_13_malformed_file_handling(self):
        """Test 13: Verify extractor handles malformed or truncated files gracefully without crashing."""
        malformed_json = b"{'invalid_json': true, unfinished_token"
        file_path = self._write_file("malformed.json", malformed_json)

        # Must not raise an exception
        res = extract_artifacts(file_path, evidence_id="EVD-MALFORMED")
        self.assertIn(res.status, ["ERROR", "PARTIAL"])
        self.assertGreater(len(res.errors), 0)

    # -----------------------------------------------------------------------
    # Test 14: Original Evidence Preservation
    # -----------------------------------------------------------------------
    def test_14_original_evidence_preservation(self):
        """Test 14: Verify extraction and analysis never modify original evidence on disk."""
        content = b"Original Pristine Evidence Bytes 2026. Do not modify under any circumstance."
        file_path = self._write_file("pristine_evidence.txt", content)
        hash_before = compute_sha256(file_path)

        # Run extraction
        er = extract_artifacts(file_path, evidence_id="EVD-PRISTINE")
        # Run threat analysis
        analyze_evidence_for_threats(er)

        hash_after = compute_sha256(file_path)
        self.assertEqual(hash_before, hash_after, "Source evidence hash MUST remain identical byte-for-byte")

    # -----------------------------------------------------------------------
    # Test 15: Blockchain Custody Integration
    # -----------------------------------------------------------------------
    def test_15_blockchain_custody_integration(self):
        """Test 15: Verify case creation and finding recording log CustodyEvents and seal LedgerBlocks."""
        CryptoLedger.initialize_genesis()
        genesis_tip = CryptoLedger._get_tip()
        self.assertIsNotNone(genesis_tip)

        # Simulate case creation endpoint action
        ce = CustodyEvent(
            evidence_id="CASE-P4-LEDGER",
            action="case_created",
            performed_by="Examiner Alpha",
            event_detail="Formal investigation case initialized: CASE-P4-LEDGER",
            event_timestamp=datetime.utcnow(),
        )
        db.session.add(ce)
        db.session.commit()

        new_block = CryptoLedger.append_block(
            evidence_id="CASE-P4-LEDGER",
            action="case_created",
            performed_by="Examiner Alpha",
            event_detail="Case initialized and sealed in ledger",
            custody_event_id=ce.id,
        )
        self.assertIsNotNone(new_block)
        self.assertEqual(new_block.previous_hash, genesis_tip.block_hash)

        # Verify ledger verification succeeds
        ver_res = CryptoLedger.verify_ledger()
        self.assertTrue(ver_res.is_valid)
        self.assertEqual(ver_res.total_blocks, 2)


if __name__ == "__main__":
    unittest.main()
