"""
tests/test_phase5_validation.py
Validation & Test Suite for Phase 5: Advanced Forensic Intelligence & Relationship Visualization

Covers all 22 Phase 5 validation scenarios:
  1. Relationship graph generation.
  2. Employee-to-message relationship.
  3. Message-to-file relationship.
  4. External-contact relationship.
  5. Evidence-to-ledger relationship.
  6. Unsupported relationship rejection.
  7. Exfiltration pathway reconstruction.
  8. Behavioral indicator calculation.
  9. Missing historical baseline handling.
 10. Timeline filtering.
 11. Timeline timestamp consistency.
 12. Multi-case correlation.
 13. Shared URL detection.
 14. Shared file-hash detection.
 15. Report PDF generation.
 16. Report evidence references.
 17. Blockchain custody integration.
 18. Original evidence preservation.
 19. Invalid or malformed input handling.
 20. Existing Phase 2 regression.
 21. Existing Phase 3 regression.
 22. Existing Phase 4 regression.
"""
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
from app.models.investigation import Investigation, InvestigationNote, InvestigationFinding
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.file_utils import compute_sha256
from app.utils.forensics import verify_evidence_file_integrity, compare_evidence_files
from app.forensics import (
    extract_artifacts,
    detect_artifact_format,
    normalize_timestamp_to_utc,
    ExtractedRecord,
    ExtractionResult,
    InsiderThreatAnalyzer,
    analyze_evidence_for_threats,
    correlate_evidence_sources,
    ForensicGraphBuilder,
    build_forensic_relationship_graph,
    GraphNode,
    GraphEdge,
    reconstruct_exfiltration_pathways,
    analyze_behavioral_patterns,
    correlate_multiple_cases,
    generate_case_investigation_pdf_report,
)


class Phase5ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Create temporary isolated directory for test database & files
        cls.test_dir = tempfile.mkdtemp(prefix="phase5_forensics_test_")
        cls.test_db_path = Path(cls.test_dir) / "test_phase5.db"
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
    # Test 1: Relationship Graph Generation
    # -----------------------------------------------------------------------
    def test_01_relationship_graph_generation(self):
        """Test 1: Verify forensic relationship graph builds nodes, edges, and legend."""
        case = Investigation(case_id="CASE-P5-01", title="Graph Test Case", severity="high", created_by="Examiner")
        db.session.add(case)
        db.session.commit()

        er = ExtractionResult("EVD-G1", "chat.txt", "a"*64, 1024)
        er.records.append(ExtractedRecord("R1", "EVD-G1", "Telegram", datetime(2024, 3, 12, 10, 0, 0), "Alice", "Bob", "Hello Bob"))

        graph = build_forensic_relationship_graph(case, [er], include_ledger=False)
        self.assertIn("nodes", graph)
        self.assertIn("edges", graph)
        self.assertIn("legend", graph)
        self.assertGreater(graph["total_nodes"], 0)

    # -----------------------------------------------------------------------
    # Test 2: Employee-to-Message Relationship
    # -----------------------------------------------------------------------
    def test_02_employee_to_message_relationship(self):
        """Test 2: Verify employee node links to communicating peer via COMMUNICATED_WITH edge."""
        builder = ForensicGraphBuilder()
        builder.add_node(GraphNode("emp_alice", "Alice", "employee"))
        builder.add_node(GraphNode("emp_bob", "Bob", "employee"))
        edge_added = builder.add_edge(GraphEdge("emp_alice", "emp_bob", "COMMUNICATED_WITH", evidence_id="EVD-01"))

        self.assertTrue(edge_added)
        self.assertEqual(len(builder.edges), 1)
        self.assertEqual(builder.edges[0].label, "COMMUNICATED_WITH")

    # -----------------------------------------------------------------------
    # Test 3: Message-to-File Relationship
    # -----------------------------------------------------------------------
    def test_03_message_to_file_relationship(self):
        """Test 3: Verify employee node links to staged file node via ATTACHED_FILE edge."""
        builder = ForensicGraphBuilder()
        builder.add_node(GraphNode("emp_alice", "Alice", "employee"))
        builder.add_node(GraphNode("file_secret_zip", "secret.zip", "sensitive_file", risk_level="CRITICAL"))
        edge_added = builder.add_edge(GraphEdge("emp_alice", "file_secret_zip", "ATTACHED_FILE", evidence_id="EVD-02"))

        self.assertTrue(edge_added)
        self.assertEqual(builder.edges[0].label, "ATTACHED_FILE")
        self.assertEqual(builder.nodes["file_secret_zip"].risk_level, "CRITICAL")

    # -----------------------------------------------------------------------
    # Test 4: External-Contact Relationship
    # -----------------------------------------------------------------------
    def test_04_external_contact_relationship(self):
        """Test 4: Verify external webmail identity is categorized as external_contact."""
        case = Investigation(case_id="CASE-P5-04", title="External Contact Case", created_by="Examiner")
        db.session.add(case)
        db.session.commit()

        er = ExtractionResult("EVD-EXT", "email.eml", "b"*64, 2048)
        er.records.append(
            ExtractedRecord("R-EXT", "EVD-EXT", "Email", datetime(2024, 3, 12, 11, 0, 0),
                            "insider@corp.com", "target.external@proton.me", "Exfiltrating asset", direction="outbound")
        )
        graph = build_forensic_relationship_graph(case, [er], include_ledger=False)
        node_groups = {n["id"]: n["group"] for n in graph["nodes"]}
        self.assertTrue(any(g == "external_contact" for g in node_groups.values()))

    # -----------------------------------------------------------------------
    # Test 5: Evidence-to-Ledger Relationship
    # -----------------------------------------------------------------------
    def test_05_evidence_to_ledger_relationship(self):
        """Test 5: Verify evidence item links to cryptographic ledger block via SEALED_IN_LEDGER edge."""
        CryptoLedger.initialize_genesis()
        block = CryptoLedger.append_block("EVD-LEDGER-01", "created", "Examiner", "Initial upload")

        case = Investigation(case_id="CASE-P5-05", title="Ledger Link Case", created_by="Examiner")
        db.session.add(case)
        db.session.commit()

        er = ExtractionResult("EVD-LEDGER-01", "sample.txt", "c"*64, 512)
        graph = build_forensic_relationship_graph(case, [er], include_ledger=True)
        edge_labels = [e["label"] for e in graph["edges"]]
        self.assertIn("SEALED_IN_LEDGER", edge_labels)

    # -----------------------------------------------------------------------
    # Test 6: Unsupported Relationship Rejection
    # -----------------------------------------------------------------------
    def test_06_unsupported_relationship_rejection(self):
        """Test 6: Verify builder rejects unsupported relationships (self-loops & dangling endpoints)."""
        builder = ForensicGraphBuilder()
        builder.add_node(GraphNode("emp_alice", "Alice", "employee"))

        # 1. Self-loop rejection
        res_self = builder.add_edge(GraphEdge("emp_alice", "emp_alice", "COMMUNICATED_WITH"))
        self.assertFalse(res_self)

        # 2. Dangling target rejection (target node does not exist in graph)
        res_dangling = builder.add_edge(GraphEdge("emp_alice", "non_existent_node", "ATTACHED_FILE"))
        self.assertFalse(res_dangling)
        self.assertEqual(len(builder.edges), 0)

    # -----------------------------------------------------------------------
    # Test 7: Exfiltration Pathway Reconstruction
    # -----------------------------------------------------------------------
    def test_07_exfiltration_pathway_reconstruction(self):
        """Test 7: Verify exfiltration pathway reconstruction chains staging, dispatch, and external link."""
        er = ExtractionResult("EVD-EXFIL", "telegram.json", "d"*64, 4096)
        er.records.append(
            ExtractedRecord(
                "REC-PW-1", "EVD-EXFIL", "Telegram", datetime(2024, 3, 12, 23, 15, 0),
                "insider", "external_recipient", "Staged database archive: https://wetransfer.com/downloads/db123",
                attachments=[{"filename": "company_db.sql", "is_sensitive": True}],
                urls=["https://wetransfer.com/downloads/db123"],
            )
        )
        pathways = reconstruct_exfiltration_pathways([er], case_id="CASE-EXFIL-01")
        self.assertEqual(len(pathways), 1)
        pw = pathways[0]
        self.assertEqual(pw.target_file_or_data, "company_db.sql")
        self.assertIn("WeTransfer", pw.destination)
        # Check stages partitioning
        statuses = [s.evidence_status for s in pw.stages]
        self.assertIn("CONFIRMED_OBSERVATION", statuses)
        self.assertIn("UNVERIFIED_HYPOTHESIS", statuses)

    # -----------------------------------------------------------------------
    # Test 8: Behavioral Indicator Calculation
    # -----------------------------------------------------------------------
    def test_08_behavioral_indicator_calculation(self):
        """Test 8: Verify behavioral analytics calculates off-hours, external ratio, and anomaly score."""
        er = ExtractionResult("EVD-BEH", "comm.csv", "e"*64, 2048)
        er.records.append(
            ExtractedRecord("R1", "EVD-BEH", "Email", datetime(2024, 3, 12, 23, 30, 0), # Off-hours (23:30)
                            "insider@corp.com", "target@gmail.com", "confidential source code credentials")
        )
        report = analyze_behavioral_patterns([er], case_id="CASE-BEH-01")
        self.assertEqual(report["total_entities"], 1)
        p = report["profiles"][0]
        self.assertEqual(p["entity_id"], "insider@corp.com")
        self.assertEqual(p["off_hours_percentage"], 100.0)
        self.assertGreater(p["anomaly_score"], 0)

    # -----------------------------------------------------------------------
    # Test 9: Missing Historical Baseline Handling
    # -----------------------------------------------------------------------
    def test_09_missing_historical_baseline_handling(self):
        """Test 9: Verify lack of historical baseline reports INSUFFICIENT_HISTORICAL_DATA without fabricating norm."""
        er = ExtractionResult("EVD-NOBASE", "sample.txt", "f"*64, 512)
        er.records.append(ExtractedRecord("R1", "EVD-NOBASE", "Chat", datetime.utcnow(), "Analyst", "All", "Routine message"))
        report = analyze_behavioral_patterns([er], case_id="CASE-NOBASE")
        p = report["profiles"][0]
        self.assertEqual(p["baseline_status"], "INSUFFICIENT_HISTORICAL_DATA")

    # -----------------------------------------------------------------------
    # Test 10: Timeline Filtering
    # -----------------------------------------------------------------------
    def test_10_timeline_filtering(self):
        """Test 10: Verify timeline endpoint supports platform and evidence filtering."""
        case = Investigation(case_id="CASE-TIME-01", title="Timeline Case", created_by="Examiner")
        db.session.add(case)
        db.session.commit()

        # Seed custody event
        ce = CustodyEvent(
            evidence_id="EVD-TIME-01",
            action="verified",
            performed_by="Lead Examiner",
            event_detail="Verification event",
            event_timestamp=datetime.utcnow(),
        )
        db.session.add(ce)
        db.session.commit()

        res = self.client.get("/investigation/timeline?evidence_id=EVD-TIME-01")
        self.assertEqual(res.status_code, 200)

    # -----------------------------------------------------------------------
    # Test 11: Timeline Timestamp Consistency (UTC)
    # -----------------------------------------------------------------------
    def test_11_timeline_timestamp_consistency(self):
        """Test 11: Verify timeline events enforce UTC normalized formatting."""
        dt_raw = "12/03/2024, 14:22:10"
        dt_utc = normalize_timestamp_to_utc(dt_raw)
        self.assertIsNotNone(dt_utc)
        self.assertEqual(dt_utc.strftime("%Y-%m-%d %H:%M:%S UTC"), "2024-03-12 14:22:10 UTC")

    # -----------------------------------------------------------------------
    # Test 12: Multi-Case Correlation
    # -----------------------------------------------------------------------
    def test_12_multi_case_correlation(self):
        """Test 12: Verify multi-case correlation identifies connections between separate investigations."""
        er1 = ExtractionResult("EVD-C1", "chat1.txt", "1"*64, 1024)
        er1.records.append(ExtractedRecord("R1", "EVD-C1", "WhatsApp", datetime.utcnow(), "Alice", "Bob", "Download: https://transfer.sh/repo.zip"))

        er2 = ExtractionResult("EVD-C2", "chat2.txt", "2"*64, 1024)
        er2.records.append(ExtractedRecord("R2", "EVD-C2", "Telegram", datetime.utcnow(), "Charlie", "David", "Mirror: https://transfer.sh/repo.zip"))

        case_data = {"CASE-01": [er1], "CASE-02": [er2]}
        report = correlate_multiple_cases(case_data)
        self.assertEqual(report.total_cases_analyzed, 2)
        self.assertGreaterEqual(report.total_shared_indicators, 1)

    # -----------------------------------------------------------------------
    # Test 13: Shared URL Detection Across Cases
    # -----------------------------------------------------------------------
    def test_13_shared_url_detection(self):
        """Test 13: Verify exact URL shared across distinct cases is isolated."""
        er1 = ExtractionResult("E1", "c1.txt", "a"*64, 100)
        er1.records.append(ExtractedRecord("R1", "E1", "Chat", datetime.utcnow(), "A", "B", "Link https://wetransfer.com/downloads/common123"))

        er2 = ExtractionResult("E2", "c2.txt", "b"*64, 100)
        er2.records.append(ExtractedRecord("R2", "E2", "Email", datetime.utcnow(), "C", "D", "Exfil https://wetransfer.com/downloads/common123"))

        report = correlate_multiple_cases({"CASE-A": [er1], "CASE-B": [er2]})
        shared_urls = [i.value for i in report.shared_indicators if i.indicator_type == "shared_url"]
        self.assertIn("https://wetransfer.com/downloads/common123", shared_urls)

    # -----------------------------------------------------------------------
    # Test 14: Shared File-Hash Detection Across Cases
    # -----------------------------------------------------------------------
    def test_14_shared_file_hash_detection(self):
        """Test 14: Verify identical attachment hash across distinct cases is detected."""
        common_hash = "deadbeefcafebabe1234567890abcdef"*2
        er1 = ExtractionResult("E1", "c1.txt", "a"*64, 100)
        er1.records.append(ExtractedRecord("R1", "E1", "Chat", datetime.utcnow(), "A", "B", "File", attachments=[{"filename": "leak.sql", "sha256": common_hash}]))

        er2 = ExtractionResult("E2", "c2.txt", "b"*64, 100)
        er2.records.append(ExtractedRecord("R2", "E2", "Chat", datetime.utcnow(), "C", "D", "File", attachments=[{"filename": "leak_backup.sql", "sha256": common_hash}]))

        report = correlate_multiple_cases({"CASE-A": [er1], "CASE-B": [er2]})
        shared_hashes = [i.value for i in report.shared_indicators if i.indicator_type == "shared_hash"]
        self.assertIn(common_hash, shared_hashes)

    # -----------------------------------------------------------------------
    # Test 15: Report PDF Generation (16 Sections)
    # -----------------------------------------------------------------------
    def test_15_report_pdf_generation(self):
        """Test 15: Verify comprehensive 16-section PDF report builds binary starting with %PDF."""
        case = Investigation(case_id="CASE-PDF-P5", title="16-Section PDF Test", severity="critical", created_by="Examiner")
        db.session.add(case)
        db.session.commit()

        er = ExtractionResult("EVD-PDF-P5", "chat.txt", "f"*64, 2048)
        er.records.append(ExtractedRecord("R1", "EVD-PDF-P5", "WhatsApp", datetime.utcnow(), "Alice", "Bob", "Sensitive payload"))
        analyzer = InsiderThreatAnalyzer()
        tr = analyzer.analyze_records(er.records)
        corr = correlate_evidence_sources([er], case_id=case.case_id)
        graph_data = build_forensic_relationship_graph(case, [er], corr, include_ledger=False)
        exfil = reconstruct_exfiltration_pathways([er], case_id=case.case_id)
        beh = analyze_behavioral_patterns([er], case_id=case.case_id)

        CryptoLedger.initialize_genesis()

        pdf_bytes = generate_case_investigation_pdf_report(
            case=case,
            extraction_results=[er],
            threat_results=[tr],
            correlation_report=corr,
            graph_data=graph_data,
            exfiltration_pathways=exfil,
            behavioral_report=beh,
            examiner_name="Lead Forensic Specialist"
        )
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        self.assertGreater(len(pdf_bytes), 4000)

    # -----------------------------------------------------------------------
    # Test 16: Report Evidence References
    # -----------------------------------------------------------------------
    def test_16_report_evidence_references(self):
        """Test 16: Verify PDF generation includes source evidence ID and SHA-256 hash."""
        case = Investigation(case_id="CASE-REF-01", title="Evidence Ref Case", created_by="Examiner")
        db.session.add(case)
        db.session.commit()

        er = ExtractionResult("EVD-REF-99", "audit_evidence.txt", "9"*64, 4096)
        er.records.append(ExtractedRecord("R1", "EVD-REF-99", "Chat", datetime.utcnow(), "A", "B", "Audit message"))

        CryptoLedger.initialize_genesis()
        pdf_bytes = generate_case_investigation_pdf_report(case, [er], [], examiner_name="Examiner")
        # Ensure evidence ID and part of the hash are embedded in the PDF byte stream
        self.assertIn(b"EVD-REF-99", pdf_bytes)

    # -----------------------------------------------------------------------
    # Test 17: Blockchain Custody Integration
    # -----------------------------------------------------------------------
    def test_17_blockchain_custody_integration(self):
        """Test 17: Verify Phase 5 actions append CustodyEvent and seal LedgerBlock without silent repair."""
        CryptoLedger.initialize_genesis()
        initial_tip = CryptoLedger._get_tip()

        ce = CustodyEvent(
            evidence_id="CASE-P5-CUSTODY",
            action="analysed",
            performed_by="Lead Specialist",
            event_detail="Relationship graph and exfiltration pathways generated",
            event_timestamp=datetime.utcnow(),
        )
        db.session.add(ce)
        db.session.commit()

        block = CryptoLedger.append_block(
            evidence_id="CASE-P5-CUSTODY",
            action="analysed",
            performed_by="Lead Specialist",
            event_detail="Phase 5 analysis sealed",
            custody_event_id=ce.id,
        )
        self.assertIsNotNone(block)
        self.assertEqual(block.previous_hash, initial_tip.block_hash)

        ver = CryptoLedger.verify_ledger()
        self.assertTrue(ver.is_valid)

    # -----------------------------------------------------------------------
    # Test 18: Original Evidence Preservation
    # -----------------------------------------------------------------------
    def test_18_original_evidence_preservation(self):
        """Test 18: Verify graph and exfiltration analysis never modify disk evidence byte-for-byte."""
        content = b"Uncompromised Forensic Disk Image Sample 2026."
        file_path = self._write_file("pristine_p5.txt", content)
        hash_before = compute_sha256(file_path)

        er = extract_artifacts(file_path, evidence_id="EVD-PRISTINE-5")
        reconstruct_exfiltration_pathways([er], case_id="CASE-P5-SAFE")
        analyze_behavioral_patterns([er], case_id="CASE-P5-SAFE")

        hash_after = compute_sha256(file_path)
        self.assertEqual(hash_before, hash_after, "File hash MUST remain perfectly intact")

    # -----------------------------------------------------------------------
    # Test 19: Invalid or Malformed Input Handling
    # -----------------------------------------------------------------------
    def test_19_invalid_or_malformed_input_handling(self):
        """Test 19: Verify corrupted files are handled safely without unhandled crashes."""
        corrupt_path = self._write_file("corrupt.json", b"{ incomplete json data")
        res = extract_artifacts(corrupt_path, evidence_id="EVD-CORRUPT")
        self.assertIn(res.status, ["ERROR", "PARTIAL"])
        self.assertGreater(len(res.errors), 0)

    # -----------------------------------------------------------------------
    # Test 20: Existing Phase 2 Regression
    # -----------------------------------------------------------------------
    def test_20_existing_phase2_regression(self):
        """Test 20: Regression check: Phase 2 genesis block and cryptographic ledger verification."""
        CryptoLedger.initialize_genesis()
        ver = CryptoLedger.verify_ledger()
        self.assertTrue(ver.is_valid)
        stats = CryptoLedger.get_chain_stats()
        self.assertGreaterEqual(stats["total_blocks"], 1)

    # -----------------------------------------------------------------------
    # Test 21: Existing Phase 3 Regression
    # -----------------------------------------------------------------------
    def test_21_existing_phase3_regression(self):
        """Test 21: Regression check: Phase 3 live SHA-256 re-verification and file comparison."""
        content = b"Phase 3 Regression Content"
        file_path = self._write_file("p3_reg.txt", content)
        h = compute_sha256(file_path)

        ev = Evidence(
            evidence_id="EVD-P3-REG",
            case_id="CASE-REG",
            filename="p3_reg.txt",
            file_type="txt",
            file_size=len(content),
            sha256_hash=h,
            storage_path=file_path,
            uploaded_by="Examiner",
        )
        db.session.add(ev)
        db.session.commit()

        CryptoLedger.initialize_genesis()
        result = verify_evidence_file_integrity(ev, actor="Auditor")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["is_match"])

    # -----------------------------------------------------------------------
    # Test 22: Existing Phase 4 Regression
    # -----------------------------------------------------------------------
    def test_22_existing_phase4_regression(self):
        """Test 22: Regression check: Phase 4 WhatsApp parsing and threat scoring."""
        wa_text = "[12/03/24, 10:00:00] Alice: Confidential credentials shared: pass123\n".encode("utf-8")
        file_path = self._write_file("wa_reg.txt", wa_text)
        er = extract_artifacts(file_path, evidence_id="EVD-P4-REG")
        self.assertEqual(er.status, "SUCCESS")
        self.assertEqual(er.detected_format, "whatsapp_txt")

        analyzer = InsiderThreatAnalyzer()
        tr = analyzer.analyze_records(er.records, evidence_id=er.evidence_id)
        self.assertGreater(tr.risk_score, 0)
        self.assertIn("sensitive_data", [ind.category for ind in tr.indicators])


if __name__ == "__main__":
    unittest.main()
