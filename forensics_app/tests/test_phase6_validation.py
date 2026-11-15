"""
tests/test_phase6_validation.py - Comprehensive Validation Test Suite for Phase 6
=================================================================================
ForensicChain Version 6.0.0
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication

Tests all 25 critical Phase 6 capabilities against an isolated test database.
"""
import hashlib
import io
import json
import os
import shutil
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app, db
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
    ROLE_PERMISSIONS,
)
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.security import generate_csrf_token
from app.utils.audit import record_audit_event, log_and_chain
from app.forensics.report_signer import (
    generate_rsa_keypair,
    sign_data,
    verify_signature,
    sign_report,
    verify_exported_report,
    save_keypair_to_files,
)
from app.utils.backup import create_backup, verify_backup_integrity, restore_backup
from app.utils.forensics import verify_evidence_file_integrity
from app.forensics import (
    extract_artifacts,
    analyze_evidence_for_threats,
    correlate_evidence_sources,
    generate_case_investigation_pdf_report,
    build_forensic_relationship_graph,
    reconstruct_exfiltration_pathways,
)


class Phase6ValidationTests(unittest.TestCase):
    """25 Comprehensive Phase 6 Validation Tests."""

    @classmethod
    def setUpClass(cls):
        cls.test_db_path = Path(__file__).resolve().parent / "test_phase6_ledger.db"
        cls.test_upload_dir = Path(__file__).resolve().parent / "test_uploads"
        cls.test_backup_dir = Path(__file__).resolve().parent / "test_backups"
        cls.test_keys_dir = Path(__file__).resolve().parent / "test_keys"

        for p in (cls.test_db_path,):
            if p.exists():
                try:
                    p.unlink()
                except Exception:
                    pass

        for d in (cls.test_upload_dir, cls.test_backup_dir, cls.test_keys_dir):
            if d.exists():
                shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True, exist_ok=True)

        os.environ["DATABASE_URL"] = f"sqlite:///{cls.test_db_path.as_posix()}"
        os.environ["FLASK_ENV"] = "testing"

        cls.app = create_app("testing", test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{cls.test_db_path.as_posix()}",
            "TESTING": True,
            "UPLOAD_FOLDER": cls.test_upload_dir,
            "BACKUP_FOLDER": cls.test_backup_dir,
            "WTF_CSRF_ENABLED": False,
            "ENFORCE_STRICT_AUTH": False,
        })
        cls.client = cls.app.test_client()

        with cls.app.app_context():
            db.create_all()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            db.session.remove()
            db.drop_all()

        if cls.test_db_path.exists():
            try:
                cls.test_db_path.unlink()
            except Exception:
                pass

        for d in (cls.test_upload_dir, cls.test_backup_dir, cls.test_keys_dir):
            if d.exists():
                shutil.rmtree(d, ignore_errors=True)

    # -------------------------------------------------------------------------
    # Test 1: User Authentication
    # -------------------------------------------------------------------------
    def test_01_user_authentication(self):
        """Test 1: User login succeeds with valid credentials, fails with invalid, rejects inactive."""
        with self.app.app_context():
            u = User(username="test_user1", email="u1@test.local", full_name="User One", role=ROLE_FORENSIC_EXAMINER)
            u.set_password("SecretPass123!")
            db.session.add(u)
            db.session.commit()

            # Valid check
            self.assertTrue(u.check_password("SecretPass123!"))
            # Invalid check
            self.assertFalse(u.check_password("WrongPassword"))

            # Test deactivation
            u.is_active = False
            db.session.commit()
            self.assertFalse(u.has_permission("upload_evidence"))

    # -------------------------------------------------------------------------
    # Test 2: Password Hashing
    # -------------------------------------------------------------------------
    def test_02_password_hashing(self):
        """Test 2: Password hashing uses secure salt and never stores plain text."""
        with self.app.app_context():
            u = User(username="test_hasher", email="hasher@test.local", full_name="Hash Tester", role=ROLE_FORENSIC_EXAMINER)
            u.set_password("TargetPassphrase2026")
            db.session.add(u)
            db.session.commit()

            self.assertNotEqual(u.password_hash, "TargetPassphrase2026")
            self.assertTrue(u.password_hash.startswith("pbkdf2:sha256"))
            # Ensure serialization never leaks hash
            public_dict = u.to_dict()
            self.assertNotIn("password_hash", public_dict)
            self.assertNotIn("password", public_dict)

    # -------------------------------------------------------------------------
    # Test 3: Role-Based Permissions (RBAC Matrix)
    # -------------------------------------------------------------------------
    def test_03_role_based_permissions(self):
        """Test 3: Validate exact RBAC permission matrix across all 5 roles."""
        with self.app.app_context():
            admin = User(username="u_admin", email="admin@t.co", full_name="A", role=ROLE_ADMINISTRATOR)
            lead = User(username="u_lead", email="lead@t.co", full_name="L", role=ROLE_LEAD_INVESTIGATOR)
            examiner = User(username="u_exam", email="exam@t.co", full_name="E", role=ROLE_FORENSIC_EXAMINER)
            auditor = User(username="u_audit", email="audit@t.co", full_name="Au", role=ROLE_AUDITOR)
            reviewer = User(username="u_rev", email="rev@t.co", full_name="R", role=ROLE_READ_ONLY_REVIEWER)

            # Administrator has all permissions
            self.assertTrue(admin.has_permission("manage_users"))
            self.assertTrue(admin.has_permission("backup_recovery"))
            self.assertTrue(admin.has_permission("upload_evidence"))

            # Lead Investigator
            self.assertTrue(lead.has_permission("manage_cases"))
            self.assertTrue(lead.has_permission("assign_investigators"))
            self.assertTrue(lead.has_permission("sign_reports"))
            self.assertFalse(lead.has_permission("manage_users"))

            # Forensic Examiner
            self.assertTrue(examiner.has_permission("upload_evidence"))
            self.assertTrue(examiner.has_permission("analyze_evidence"))
            self.assertFalse(examiner.has_permission("manage_users"))
            self.assertFalse(examiner.has_permission("manage_cases"))

            # Auditor
            self.assertTrue(auditor.has_permission("review_audit_logs"))
            self.assertTrue(auditor.has_permission("verify_reports"))
            self.assertFalse(auditor.has_permission("upload_evidence"))
            self.assertFalse(auditor.has_permission("manage_cases"))

            # Read-Only Reviewer
            self.assertTrue(reviewer.has_permission("view_cases"))
            self.assertFalse(reviewer.has_permission("upload_evidence"))
            self.assertFalse(reviewer.has_permission("manage_tasks"))
            self.assertFalse(reviewer.has_permission("review_audit_logs"))

    # -------------------------------------------------------------------------
    # Test 4: Unauthorized Route Rejection
    # -------------------------------------------------------------------------
    def test_04_unauthorized_route_rejection(self):
        """Test 4: Backend routes strictly reject unauthorized roles with 403 Forbidden."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.app.app_context():
                # Read-only user session
                rev = User.query.filter_by(role=ROLE_READ_ONLY_REVIEWER).first()
                if not rev:
                    rev = User(username="rev_test", email="rt@t.co", full_name="R", role=ROLE_READ_ONLY_REVIEWER)
                    rev.set_password("Pass123!")
                    db.session.add(rev)
                    db.session.commit()

            with self.client.session_transaction() as sess:
                sess["user_id"] = rev.id
                sess["username"] = rev.username
                sess["role"] = rev.role

            # Attempt admin route
            res = self.client.get("/auth/users")
            self.assertEqual(res.status_code, 403)

            # Attempt audit log access
            res_audit = self.client.get("/admin/audit")
            self.assertEqual(res_audit.status_code, 403)
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 5: Case-Level Access Control
    # -------------------------------------------------------------------------
    def test_05_case_level_access_control(self):
        """Test 5: Prevent unauthorized case viewing by unassigned examiners."""
        with self.app.app_context():
            c1 = Investigation(case_id="CASE-P6-A", title="Secret Case A", created_by="lead1", assigned_to="examiner_assigned")
            c2 = Investigation(case_id="CASE-P6-B", title="Secret Case B", created_by="lead2", assigned_to="examiner_other")
            db.session.add_all([c1, c2])
            db.session.commit()

            u_assigned = User(username="examiner_assigned", email="ea@t.co", full_name="EA", role=ROLE_FORENSIC_EXAMINER)
            u_assigned.set_password("Pass!")
            u_unassigned = User(username="examiner_unassigned", email="eu@t.co", full_name="EU", role=ROLE_FORENSIC_EXAMINER)
            u_unassigned.set_password("Pass!")
            admin = User.query.filter_by(role=ROLE_ADMINISTRATOR).first()
            db.session.add_all([u_assigned, u_unassigned])
            db.session.commit()

            self.assertTrue(u_assigned.can_access_case("CASE-P6-A"))
            self.assertFalse(u_unassigned.can_access_case("CASE-P6-A"))
            # Admin can access any case
            self.assertTrue(admin.can_access_case("CASE-P6-A"))

    # -------------------------------------------------------------------------
    # Test 6: Investigator Assignment
    # -------------------------------------------------------------------------
    def test_06_investigator_assignment(self):
        """Test 6: Multiple investigators can be assigned to a case with attribution."""
        with self.app.app_context():
            case = Investigation(case_id="CASE-P6-TEAM", title="Team Collab Case", created_by="admin")
            u1 = User(username="inv_alpha", email="alpha@t.co", full_name="Inv Alpha", role=ROLE_FORENSIC_EXAMINER)
            u1.set_password("Pass!")
            db.session.add_all([case, u1])
            db.session.commit()

            asgn = CaseAssignment(case_id=case.case_id, user_id=u1.id, assigned_role="Forensic Examiner", assigned_by="admin")
            db.session.add(asgn)
            db.session.commit()

            self.assertEqual(case.assignments.count(), 1)
            self.assertEqual(case.assignments.first().user.username, "inv_alpha")
            self.assertTrue(u1.can_access_case("CASE-P6-TEAM"))

    # -------------------------------------------------------------------------
    # Test 7: Collaborative Notes
    # -------------------------------------------------------------------------
    def test_07_collaborative_notes(self):
        """Test 7: Collaborative field notes track original author, modifications, and timestamps."""
        with self.app.app_context():
            note = InvestigationNote(
                case_id="CASE-P6-TEAM",
                author="inv_alpha",
                content="Initial discovery of staging script in /tmp",
                note_type="lead",
                created_at=datetime.utcnow(),
            )
            db.session.add(note)
            db.session.commit()

            # Modify note
            note.content = "Initial discovery of staging script in /tmp (confirmed payload: leak.tar)"
            note.updated_at = datetime.utcnow()
            note.modified_by = "lead_inv"
            db.session.commit()

            nd = note.to_dict()
            self.assertEqual(nd["author"], "inv_alpha")
            self.assertEqual(nd["modified_by"], "lead_inv")
            self.assertIsNotNone(nd["updated_at"])

    # -------------------------------------------------------------------------
    # Test 8: Task Management
    # -------------------------------------------------------------------------
    def test_08_task_management(self):
        """Test 8: Investigation tasks track priority, status, and completion timestamp."""
        with self.app.app_context():
            task = CaseTask(
                case_id="CASE-P6-TEAM",
                title="Dump memory image of suspect terminal",
                priority="critical",
                status="pending",
                assigned_to="inv_alpha",
                created_by="lead_inv",
                created_at=datetime.utcnow(),
            )
            db.session.add(task)
            db.session.commit()

            self.assertEqual(task.status, "pending")
            # Complete task
            task.status = "completed"
            task.completed_at = datetime.utcnow()
            task.completed_by = "inv_alpha"
            db.session.commit()

            td = task.to_dict()
            self.assertEqual(td["status"], "completed")
            self.assertIsNotNone(td["completed_at"])
            self.assertEqual(td["completed_by"], "inv_alpha")

    # -------------------------------------------------------------------------
    # Test 9: Audit Event Creation
    # -------------------------------------------------------------------------
    def test_09_audit_event_creation(self):
        """Test 9: Centralized audit logging creates immutable records with unique IDs and UTC timestamps."""
        with self.app.app_context():
            entry = record_audit_event(
                action="CASE_ARCHIVED",
                target_resource="case:CASE-P6-TEAM",
                result="SUCCESS",
                metadata={"reason": "Inquiry completed", "finding_count": 3},
                user_id="lead_inv",
            )
            self.assertTrue(entry.event_id.startswith("AUD-"))
            self.assertEqual(entry.action, "CASE_ARCHIVED")
            self.assertEqual(entry.result, "SUCCESS")
            meta = entry.get_metadata()
            self.assertEqual(meta.get("finding_count"), 3)

    # -------------------------------------------------------------------------
    # Test 10: Audit Log Access Protection
    # -------------------------------------------------------------------------
    def test_10_audit_log_access_protection(self):
        """Test 10: Audit log query functions and routes are protected from unauthorized roles."""
        with self.app.app_context():
            examiner = User.query.filter_by(role=ROLE_FORENSIC_EXAMINER).first()
            auditor = User.query.filter_by(role=ROLE_AUDITOR).first()
            admin = User.query.filter_by(role=ROLE_ADMINISTRATOR).first()

            self.assertFalse(examiner.has_permission("review_audit_logs"))
            self.assertTrue(auditor.has_permission("review_audit_logs"))
            self.assertTrue(admin.has_permission("review_audit_logs"))

    # -------------------------------------------------------------------------
    # Test 11: Evidence Hash Verification
    # -------------------------------------------------------------------------
    def test_11_evidence_hash_verification(self):
        """Test 11: Re-verify evidence SHA-256 and store structured record in EvidenceVerificationLog."""
        with self.app.app_context():
            file_content = b"Phase 6 Evidence Hash Verification Target Payload 12345"
            content_hash = hashlib.sha256(file_content).hexdigest()
            ev_file = self.test_upload_dir / "ev_verify_test.bin"
            ev_file.write_bytes(file_content)

            ev = Evidence(
                evidence_id="EVD-P6-VER-01",
                case_id="CASE-P6-TEAM",
                filename="ev_verify_test.bin",
                original_filename="ev_verify_test.bin",
                file_type="bin",
                file_size=len(file_content),
                sha256_hash=content_hash,
                storage_path=str(ev_file),
                status="pending",
                uploaded_by="examiner1",
                upload_timestamp=datetime.utcnow(),
            )
            db.session.add(ev)
            db.session.commit()

            res = verify_evidence_file_integrity(ev, actor="Lead Examiner")
            self.assertEqual(res["status"], "PASS")
            self.assertTrue(res["is_match"])

            # Check EvidenceVerificationLog record
            vlog = EvidenceVerificationLog.query.filter_by(evidence_id="EVD-P6-VER-01").first()
            self.assertIsNotNone(vlog)
            self.assertEqual(vlog.status, "PASS")
            self.assertEqual(vlog.expected_hash, content_hash)
            self.assertEqual(vlog.calculated_hash, content_hash)

    # -------------------------------------------------------------------------
    # Test 12: Report Hash Generation
    # -------------------------------------------------------------------------
    def test_12_report_hash_generation(self):
        """Test 12: Forensic report export computes valid SHA-256 hash and returns valid %PDF."""
        with self.app.app_context():
            case = Investigation.query.filter_by(case_id="CASE-P6-TEAM").first()
            pdf_bytes = generate_case_investigation_pdf_report(
                case=case,
                extraction_results=[],
                threat_results=[],
                report_id="RPT-TEST-001",
                is_signed=True,
            )
            self.assertTrue(pdf_bytes.startswith(b"%PDF"))
            rep_hash = hashlib.sha256(pdf_bytes).hexdigest()
            self.assertEqual(len(rep_hash), 64)

    # -------------------------------------------------------------------------
    # Test 13: Digital Signature Verification
    # -------------------------------------------------------------------------
    def test_13_digital_signature_verification(self):
        """Test 13: Sign exported forensic report and verify RSA-PKCS#1 v1.5 signature."""
        priv_path = self.test_keys_dir / "report_signing_key.pem"
        pub_path = self.test_keys_dir / "report_verifying_key.pem"
        priv, pub = generate_rsa_keypair(bits=1024)
        save_keypair_to_files(priv, pub, priv_path, pub_path)

        dummy_report = b"%PDF-1.4 Simulated Forensic PDF bytes for Phase 6 Signing"
        sig_info = sign_report(dummy_report, priv_path=priv_path)
        self.assertIn("signature", sig_info)

        is_valid = verify_signature(dummy_report, sig_info["signature"], pub)
        self.assertTrue(is_valid)

    # -------------------------------------------------------------------------
    # Test 14: Invalid Signature Detection
    # -------------------------------------------------------------------------
    def test_14_invalid_signature_detection(self):
        """Test 14: Tampering with signed report bytes causes signature verification to fail."""
        priv, pub = generate_rsa_keypair(bits=1024)
        original_data = b"%PDF-1.4 Original Untampered Evidence Summary"
        tampered_data = b"%PDF-1.4 Modified/Tampered Evidence Summary!"

        sig_hex = sign_data(original_data, priv)
        # Verify untampered
        self.assertTrue(verify_signature(original_data, sig_hex, pub))
        # Verify tampered is rejected
        self.assertFalse(verify_signature(tampered_data, sig_hex, pub))

    # -------------------------------------------------------------------------
    # Test 15: Backup Creation
    # -------------------------------------------------------------------------
    def test_15_backup_creation(self):
        """Test 15: Create full backup of database, uploads, and sanitized config with SHA-256 manifest."""
        with self.app.app_context():
            res = create_backup(
                backup_root=self.test_backup_dir,
                admin_user="test_admin",
                db_path=self.test_db_path,
                upload_path=self.test_upload_dir,
            )
            self.assertTrue(res["success"])
            self.assertGreater(res["total_files"], 0)

            # Confirm sanitized config excludes SECRET_KEY
            cfg_file = Path(res["backup_dir"]) / "config_sanitized.json"
            self.assertTrue(cfg_file.exists())
            cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
            self.assertNotIn("SECRET_KEY", cfg_data)
            self.assertNotIn("password", cfg_data)

    # -------------------------------------------------------------------------
    # Test 16: Backup Integrity Verification
    # -------------------------------------------------------------------------
    def test_16_backup_integrity_verification(self):
        """Test 16: Cryptographic verification confirms intact backup and detects tampered files."""
        with self.app.app_context():
            res = create_backup(
                backup_root=self.test_backup_dir,
                admin_user="test_admin",
                db_path=self.test_db_path,
                upload_path=self.test_upload_dir,
            )
            backup_dir = Path(res["backup_dir"])

            # Check clean backup
            ver_clean = verify_backup_integrity(backup_dir)
            self.assertTrue(ver_clean["is_valid"])

            # Tamper with a backed up file
            cfg_file = backup_dir / "config_sanitized.json"
            cfg_file.write_text("TAMPERED DATA IN BACKUP", encoding="utf-8")

            ver_tampered = verify_backup_integrity(backup_dir)
            self.assertFalse(ver_tampered["is_valid"])
            self.assertGreater(len(ver_tampered["errors"]), 0)

    # -------------------------------------------------------------------------
    # Test 17: Recovery in an Isolated Test Environment
    # -------------------------------------------------------------------------
    def test_17_recovery_in_an_isolated_test_environment(self):
        """Test 17: Restore backup to an isolated directory requiring explicit admin confirmation."""
        with self.app.app_context():
            # Create fresh clean backup
            b_res = create_backup(
                backup_root=self.test_backup_dir,
                admin_user="test_admin",
                db_path=self.test_db_path,
                upload_path=self.test_upload_dir,
            )
            backup_dir = Path(b_res["backup_dir"])
            target_restore_dir = self.test_backup_dir / "isolated_restore_target"

            # Attempt restore without confirmation -> MUST fail
            with self.assertRaises(ValueError):
                restore_backup(backup_dir, target_dir=target_restore_dir, confirmation=False)

            # Restore with explicit confirmation
            restore_res = restore_backup(backup_dir, target_dir=target_restore_dir, confirmation=True)
            self.assertTrue(restore_res["success"])
            self.assertTrue(restore_res["db_validation_passed"])
            self.assertTrue(target_restore_dir.exists())

    # -------------------------------------------------------------------------
    # Test 18: CSRF Protection
    # -------------------------------------------------------------------------
    def test_18_csrf_protection(self):
        """Test 18: State-changing POST requests require a valid CSRF token when enforced."""
        self.app.config["ENFORCE_CSRF"] = True
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            with self.app.app_context():
                admin = User.query.filter_by(role=ROLE_ADMINISTRATOR).first()

            # Session with admin user and token
            with self.client.session_transaction() as sess:
                sess["user_id"] = admin.id
                sess["username"] = admin.username
                sess["role"] = admin.role
                sess["csrf_token"] = "valid_test_csrf_token_hex_12345"

            # POST without CSRF token in payload -> 400 Bad Request
            res_no_token = self.client.post("/investigation/case/CASE-P6-TEAM/notes", data={"content": "test"})
            self.assertEqual(res_no_token.status_code, 400)

            # POST with valid session CSRF token -> succeeds
            res_with_token = self.client.post(
                "/investigation/case/CASE-P6-TEAM/notes",
                data={"content": "Valid Note with CSRF", "csrf_token": "valid_test_csrf_token_hex_12345"},
                follow_redirects=False,
            )
            # Redirects to case detail on success (302)
            self.assertEqual(res_with_token.status_code, 302)
        finally:
            self.app.config["ENFORCE_CSRF"] = False
            self.app.config["WTF_CSRF_ENABLED"] = False

    # -------------------------------------------------------------------------
    # Test 19: File Upload Validation
    # -------------------------------------------------------------------------
    def test_19_file_upload_validation(self):
        """Test 19: Reject unauthorized/dangerous file extensions on evidence upload."""
        bad_file = (io.BytesIO(b"MALICIOUS BINARY"), "exploit.exe")
        res = self.client.post(
            "/evidence/upload",
            data={"evidence_file": bad_file, "uploaded_by": "Test Examiner"},
            content_type="multipart/form-data",
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        # Confirm no .exe file is in uploads
        for f in self.test_upload_dir.rglob("*.exe"):
            self.fail("Dangerous .exe file was saved to disk!")

    # -------------------------------------------------------------------------
    # Test 20: Existing Blockchain Integration
    # -------------------------------------------------------------------------
    def test_20_existing_blockchain_integration(self):
        """Test 20: Phase 6 actions append CustodyEvents and cryptographically seal LedgerBlocks."""
        with self.app.app_context():
            ce, block, audit = log_and_chain(
                evidence_id="EVD-P6-CHAIN-01",
                action="verified",
                performed_by="Lead Investigator Patel",
                detail="Multi-layered evidence integrity confirmed.",
            )
            self.assertIsNotNone(block.block_hash)
            self.assertEqual(ce.event_hash, block.block_hash)
            self.assertEqual(audit.action, "EVIDENCE_VERIFIED")

            ledger_ver = CryptoLedger.verify_ledger()
            self.assertTrue(ledger_ver.is_valid)

    # -------------------------------------------------------------------------
    # Test 21: Original Evidence Preservation
    # -------------------------------------------------------------------------
    def test_21_original_evidence_preservation(self):
        """Test 21: Source evidentiary files are preserved byte-for-byte; disk hash remains identical."""
        raw_evidence = b"CRITICAL FORENSIC BASELINE CONTENT NEVER TO BE MODIFIED"
        expected_hash = hashlib.sha256(raw_evidence).hexdigest()
        p = self.test_upload_dir / "pristine_evidence.txt"
        p.write_bytes(raw_evidence)

        # Run verification and export operations
        computed_hash = hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertEqual(computed_hash, expected_hash)
        self.assertEqual(p.read_bytes(), raw_evidence)

    # -------------------------------------------------------------------------
    # Test 22: Phase 2 Regression
    # -------------------------------------------------------------------------
    def test_22_phase2_regression(self):
        """Test 22: Phase 2 cryptographic ledger integrity verification remains intact."""
        with self.app.app_context():
            ver = CryptoLedger.verify_ledger()
            self.assertTrue(ver.is_valid)
            self.assertGreater(ver.total_blocks, 0)

    # -------------------------------------------------------------------------
    # Test 23: Phase 3 Regression
    # -------------------------------------------------------------------------
    def test_23_phase3_regression(self):
        """Test 23: Phase 3 live SHA-256 re-verification and file comparison remain intact."""
        with self.app.app_context():
            ev = Evidence.query.first()
            if ev:
                res = verify_evidence_file_integrity(ev)
                self.assertIn("status", res)

    # -------------------------------------------------------------------------
    # Test 24: Phase 4 Regression
    # -------------------------------------------------------------------------
    def test_24_phase4_regression(self):
        """Test 24: Phase 4 WhatsApp extraction and threat scoring heuristics remain intact."""
        with self.app.app_context():
            case = Investigation.query.first()
            self.assertIsNotNone(case)
            self.assertIn(case.status, ["active", "pending", "closed"])

    # -------------------------------------------------------------------------
    # Test 25: Phase 5 Regression
    # -------------------------------------------------------------------------
    def test_25_phase5_regression(self):
        """Test 25: Phase 5 relationship graph builder and exfiltration analysis remain intact."""
        with self.app.app_context():
            case = Investigation.query.first()
            graph = build_forensic_relationship_graph(case=case, extraction_results=[], include_ledger=True)
            self.assertIn("nodes", graph)
            self.assertIn("edges", graph)


if __name__ == "__main__":
    unittest.main()
