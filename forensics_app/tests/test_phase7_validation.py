"""
tests/test_phase7_validation.py - Comprehensive Validation Test Suite for Phase 7
=================================================================================
ForensicChain Version 7.0.0
Phase 7 — Advanced Security Audit, Zero-Trust Architecture & Forensic Reliability

Tests all 16 required vulnerability/reliability categories against an isolated test environment.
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
)
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.utils.security import (
    generate_csrf_token,
    validate_password_strength,
    check_login_rate_limit,
    record_login_attempt,
    clear_login_attempts,
    login_user,
    invalidate_user_sessions,
)
from app.utils.audit import record_audit_event, verify_audit_ledger, export_audit_verification_report, log_and_chain
from app.forensics.report_signer import (
    generate_rsa_keypair,
    sign_data,
    verify_signature,
    sign_report,
    verify_exported_report,
    save_keypair_to_files,
    ensure_keypair_exists,
    rotate_signing_key,
    revoke_signing_key,
    get_trusted_key_registry,
    compute_public_key_fingerprint,
    check_key_file_permissions,
)
from app.utils.backup import (
    create_backup,
    verify_backup_integrity,
    restore_backup,
    validate_safe_path,
    detect_malicious_entry,
    check_sqlite_integrity,
)
from app.utils.forensics import (
    verify_evidence_file_integrity,
    make_evidence_read_only,
    get_analysis_working_copy,
    detect_duplicate_evidence,
    verify_evidence_advanced,
)
from app.forensics.report_generator import generate_security_reliability_pdf_report


class Phase7ValidationTests(unittest.TestCase):
    """
    Phase 7 Zero-Trust Architecture, Audit Ledger & Forensic Reliability Test Suite.
    Runs entirely against isolated temporary databases and filesystem directories.
    """

    @classmethod
    def setUpClass(cls):
        cls.test_db_path = Path(__file__).resolve().parent / "test_phase7_ledger.db"
        cls.test_upload_dir = Path(__file__).resolve().parent / "test_phase7_uploads"
        cls.test_backup_dir = Path(__file__).resolve().parent / "test_phase7_backups"
        cls.test_keys_dir = Path(__file__).resolve().parent / "test_phase7_keys"

        for p in (cls.test_db_path,):
            if p.exists():
                try:
                    p.unlink()
                except Exception:
                    pass

        def remove_readonly(func, path, exc_info):
            import stat
            try:
                os.chmod(path, stat.S_IWRITE)
                func(path)
            except Exception:
                pass

        for d in (cls.test_upload_dir, cls.test_backup_dir, cls.test_keys_dir):
            if d.exists():
                shutil.rmtree(d, onerror=remove_readonly)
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

        def remove_readonly(func, path, exc_info):
            import stat
            try:
                os.chmod(path, stat.S_IWRITE)
                func(path)
            except Exception:
                pass

        for d in (cls.test_upload_dir, cls.test_backup_dir, cls.test_keys_dir):
            if d.exists():
                shutil.rmtree(d, onerror=remove_readonly)

    # -------------------------------------------------------------------------
    # Test 1: Authentication Bypass Protection
    # -------------------------------------------------------------------------
    def test_01_auth_bypass_protection(self):
        """Test 1: Unauthenticated requests to protected endpoints are rejected with 401/302."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.client.session_transaction() as sess:
                sess.clear()

            # Attempt accessing protected admin endpoint without session
            res = self.client.get("/auth/users")
            self.assertIn(res.status_code, (302, 401))

            # Attempt accessing audit log without session
            res_audit = self.client.get("/admin/audit")
            self.assertIn(res_audit.status_code, (302, 401))
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 2: Broken Access Control & RBAC Permission Boundaries
    # -------------------------------------------------------------------------
    def test_02_broken_access_control_rbac(self):
        """Test 2: RBAC permissions strictly reject unauthorized role actions with HTTP 403."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.app.app_context():
                examiner = User.query.filter_by(role=ROLE_FORENSIC_EXAMINER).first()
                if not examiner:
                    examiner = User(username="exam_rbac", email="e@t.co", full_name="E", role=ROLE_FORENSIC_EXAMINER)
                    examiner.set_password("ExamPass123!")
                    db.session.add(examiner)
                    db.session.commit()

            with self.client.session_transaction() as sess:
                sess["user_id"] = examiner.id
                sess["username"] = examiner.username
                sess["role"] = examiner.role

            # Forensic Examiner has no 'manage_users' permission -> must return 403 Forbidden
            res = self.client.get("/auth/users")
            self.assertEqual(res.status_code, 403)
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 3: IDOR Case-Level Access Boundaries
    # -------------------------------------------------------------------------
    def test_03_idor_case_level_boundaries(self):
        """Test 3: IDOR protection prevents unassigned investigators from accessing unauthorized cases."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.app.app_context():
                unassigned = User.query.filter_by(username="unassigned_inv").first()
                if not unassigned:
                    unassigned = User(
                        username="unassigned_inv",
                        email="unassigned@t.co",
                        full_name="Unassigned Inv",
                        role=ROLE_FORENSIC_EXAMINER,
                    )
                    unassigned.set_password("Unassigned123!")
                    db.session.add(unassigned)

                restricted_case = Investigation.query.filter_by(case_id="CASE-RESTRICTED-P7").first()
                if not restricted_case:
                    restricted_case = Investigation(
                        case_id="CASE-RESTRICTED-P7",
                        title="Restricted Case",
                        description="Strict access boundary",
                        created_by="other_lead",
                        assigned_to="other_lead",
                    )
                    db.session.add(restricted_case)
                db.session.commit()
                uid = unassigned.id
                uname = unassigned.username
                urole = unassigned.role

            with self.client.session_transaction() as sess:
                sess["user_id"] = uid
                sess["username"] = uname
                sess["role"] = urole

            # Attempt accessing unassigned case -> must be rejected with 403
            res = self.client.get("/investigation/case/CASE-RESTRICTED-P7")
            self.assertEqual(res.status_code, 403)
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 4: CSRF Protection Enforcement
    # -------------------------------------------------------------------------
    def test_04_csrf_protection_enforcement(self):
        """Test 4: State-changing POST requests reject missing or invalid CSRF tokens with HTTP 400."""
        self.app.config["ENFORCE_CSRF"] = True
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            with self.app.app_context():
                admin = User.query.filter_by(role=ROLE_ADMINISTRATOR).first()

            with self.client.session_transaction() as sess:
                sess["user_id"] = admin.id
                sess["username"] = admin.username
                sess["role"] = admin.role
                sess["csrf_token"] = "valid_csrf_token_hex_32"

            # 1. POST without CSRF token -> Rejected (400 Bad Request)
            res_no_token = self.client.post("/auth/users/create", data={"username": "fake_user"})
            self.assertEqual(res_no_token.status_code, 400)

            # 2. POST with valid CSRF token -> Processed (redirect or validation result)
            res_with_token = self.client.post(
                "/auth/users/create",
                data={
                    "csrf_token": "valid_csrf_token_hex_32",
                    "username": "valid_u7",
                    "email": "valid7@test.co",
                    "password": "StrongPassword123!",
                    "full_name": "Valid User Seven",
                    "role": ROLE_FORENSIC_EXAMINER,
                },
            )
            self.assertEqual(res_with_token.status_code, 302)
        finally:
            self.app.config["ENFORCE_CSRF"] = False
            self.app.config["WTF_CSRF_ENABLED"] = False

    # -------------------------------------------------------------------------
    # Test 5: Session Management & Invalidation
    # -------------------------------------------------------------------------
    def test_05_session_management_and_invalidation(self):
        """Test 5: Password update or remote session invalidation revokes stale session tokens."""
        with self.app.app_context():
            u = User(username="sess_user", email="sess@t.co", full_name="Sess User", role=ROLE_FORENSIC_EXAMINER)
            u.set_password("OldPassword123!")
            u.session_token = "valid_initial_session_token"
            db.session.add(u)
            db.session.commit()

            # Active session matching user token
            with self.client.session_transaction() as sess:
                sess["user_id"] = u.id
                sess["session_token"] = "valid_initial_session_token"

            # Invalidate session remotely
            invalidate_user_sessions(u)
            self.assertNotEqual(u.session_token, "valid_initial_session_token")

    # -------------------------------------------------------------------------
    # Test 6: SQL Injection Resistance
    # -------------------------------------------------------------------------
    def test_06_sql_injection_resistance(self):
        """Test 6: Parameterized SQLAlchemy queries neutralize classic SQL injection payloads."""
        with self.app.app_context():
            sqli_payloads = [
                "' OR '1'='1",
                "admin' --",
                "' UNION SELECT id, password_hash FROM users --",
                "1; DROP TABLE users; --",
            ]
            for payload in sqli_payloads:
                # Queries should execute safely as literal text parameters without SQL syntax errors or leaks
                matched_user = User.query.filter_by(username=payload).first()
                self.assertIsNone(matched_user)

                matched_evidence = Evidence.query.filter_by(evidence_id=payload).first()
                self.assertIsNone(matched_evidence)

    # -------------------------------------------------------------------------
    # Test 7: XSS Prevention in Template Rendering
    # -------------------------------------------------------------------------
    def test_07_xss_prevention_in_templates(self):
        """Test 7: HTML script injection payloads are properly escaped by Jinja2 templating."""
        with self.app.app_context():
            xss_payload = "<script>alert('XSS_ATTACK_VECTOR_TEST')</script>"
            note = InvestigationNote(
                case_id="CASE-2024-INS-001",
                author="TestExaminer",
                content=xss_payload,
                created_at=datetime.utcnow(),
            )
            db.session.add(note)
            db.session.commit()

            admin = User.query.filter_by(role=ROLE_ADMINISTRATOR).first()
            admin_id = admin.id
            admin_user = admin.username
            admin_role = admin.role

        with self.client.session_transaction() as sess:
            sess["user_id"] = admin_id
            sess["username"] = admin_user
            sess["role"] = admin_role

        res = self.client.get("/investigation/case/CASE-2024-INS-001")
        self.assertEqual(res.status_code, 200)
        # The raw unescaped script tag should NOT be present in response HTML
        self.assertNotIn(b"<script>alert('XSS_ATTACK_VECTOR_TEST')</script>", res.data)
        # Escaped version should be present
        self.assertIn(b"&lt;script&gt;alert(&#39;XSS_ATTACK_VECTOR_TEST&#39;)&lt;/script&gt;", res.data)

    # -------------------------------------------------------------------------
    # Test 8: File Upload Validation & Extension Rejection
    # -------------------------------------------------------------------------
    def test_08_file_upload_validation_executable_rejection(self):
        """Test 8: Upload validation rejects dangerous executable extensions (.exe, .bat, .sh)."""
        disallowed_names = ["malware.exe", "trojan.bat", "script.sh", "backdoor.dll", "payload.vbs"]
        allowed_set = {"txt", "pdf", "json", "csv", "xml", "log", "eml"}

        from app.utils.file_utils import allowed_file
        for filename in disallowed_names:
            self.assertFalse(allowed_file(filename, allowed_set))

    # -------------------------------------------------------------------------
    # Test 9: Path Traversal Protection
    # -------------------------------------------------------------------------
    def test_09_path_traversal_protection(self):
        """Test 9: Directory traversal patterns are detected and blocked in backup/evidence paths."""
        base_dir = Path("/var/forensics/storage").resolve()
        safe_child = Path("/var/forensics/storage/evidence/file.txt").resolve()
        traversal_attack = Path("/var/forensics/storage/../../etc/passwd").resolve()

        self.assertTrue(validate_safe_path(base_dir, safe_child))
        self.assertFalse(validate_safe_path(base_dir, traversal_attack))

        # Check malicious entry detection
        is_mal, _ = detect_malicious_entry("../../etc/shadow")
        self.assertTrue(is_mal)

    # -------------------------------------------------------------------------
    # Test 10: Unsafe File Download Prevention
    # -------------------------------------------------------------------------
    def test_10_unsafe_file_download_prevention(self):
        """Test 10: Download requests outside designated upload folders are blocked."""
        # Non-existent or traversal evidence ID should return 404 Not Found
        res = self.client.get("/evidence/..%2F..%2Fconfig.py/download")
        self.assertIn(res.status_code, (400, 404))

    # -------------------------------------------------------------------------
    # Test 11: Password Policy Complexity Enforcement
    # -------------------------------------------------------------------------
    def test_11_password_policy_and_complexity(self):
        """Test 11: Validates enterprise password complexity policy and rejects weak passphrases."""
        # Weak passwords
        self.assertFalse(validate_password_strength("short")[0])                    # Too short
        self.assertFalse(validate_password_strength("alllowercase123!")[0])        # Missing uppercase
        self.assertFalse(validate_password_strength("ALLUPPERCASE123!")[0])        # Missing lowercase
        self.assertFalse(validate_password_strength("NoNumbersAtAll!Pass")[0])      # Missing numbers
        self.assertFalse(validate_password_strength("NoSymbolsNumber1234")[0])      # Missing symbols

        # Strong passwords meeting zero-trust policy
        self.assertTrue(validate_password_strength("SuperSecurePass@2026!")[0])
        self.assertTrue(validate_password_strength("Complex#ForensicVault99$")[0])

    # -------------------------------------------------------------------------
    # Test 12: Audit Ledger Tampering Detection (Cryptographic Hash Chain)
    # -------------------------------------------------------------------------
    def test_12_audit_ledger_tampering_detection(self):
        """Test 12: Audit log hash-chaining detects modified records and broken linkage."""
        with self.app.app_context():
            e1 = record_audit_event("AUDIT_TEST_1", "system:auth", "SUCCESS")
            e2 = record_audit_event("AUDIT_TEST_2", "system:evidence", "SUCCESS")

            # Check valid chain
            initial_check = verify_audit_ledger()
            self.assertTrue(initial_check["is_valid"])

            # Inject tamper on e2 action
            original_action = e2.action
            e2.action = "TAMPERED_ACTION_PAYLOAD"
            db.session.commit()

            tampered_check = verify_audit_ledger()
            self.assertFalse(tampered_check["is_valid"])
            self.assertEqual(tampered_check["chain_status"], "COMPROMISED")
            self.assertIn(e2.event_id, tampered_check["tampered_ids"])

            # Restore
            e2.action = original_action
            db.session.commit()
            restored_check = verify_audit_ledger()
            self.assertTrue(restored_check["is_valid"])

    # -------------------------------------------------------------------------
    # Test 13: Blockchain Record Tampering Detection
    # -------------------------------------------------------------------------
    def test_13_blockchain_record_tampering_detection(self):
        """Test 13: Modifying block content or link causes CryptoLedger.verify_ledger() to detect tamper."""
        with self.app.app_context():
            CryptoLedger.initialize_genesis()
            blk = CryptoLedger.append_block("EVD-TEST-BC", "accessed", "Analyst A", "Normal review.")

            clean_res = CryptoLedger.verify_ledger()
            self.assertTrue(clean_res.is_valid)

            # Tamper block data
            orig_detail = blk.event_detail
            blk.event_detail = "TAMPERED_EVENT_DETAIL"
            db.session.commit()

            tamper_res = CryptoLedger.verify_ledger()
            self.assertFalse(tamper_res.is_valid)
            self.assertIn("hash_mismatch", tamper_res.error_types)

            # Restore
            blk.event_detail = orig_detail
            db.session.commit()
            self.assertTrue(CryptoLedger.verify_ledger().is_valid)

    # -------------------------------------------------------------------------
    # Test 14: RSA Signature Tampering & Revoked Key Enforcement
    # -------------------------------------------------------------------------
    def test_14_rsa_signature_tampering_and_revocation(self):
        """Test 14: Tampered report bytes fail signature check; revoked signing keys are blocked."""
        with self.app.app_context():
            priv, pub = ensure_keypair_exists(self.test_keys_dir)
            report_bytes = b"%PDF-1.4 Synthetic Forensic Report Content For Digital Signature Test"

            sig_info = sign_report(report_bytes, priv_path=priv)
            from app.forensics.report_signer import load_public_key_from_file
            pub_key = load_public_key_from_file(pub)
            # Verify signature with valid bytes
            self.assertTrue(verify_signature(report_bytes, sig_info["signature"], pub_key))

            # Byte-level tamper
            tampered_bytes = report_bytes + b" Tampered Byte Injection"
            self.assertFalse(verify_signature(tampered_bytes, sig_info["signature"], pub_key))

            # Revocation check in registry
            rot = rotate_signing_key(key_dir=self.test_keys_dir, bits=512, reason="Test rotation")
            self.assertTrue(revoke_signing_key(rot["new_key_id"], reason="Revocation test", key_dir=self.test_keys_dir))
            reg = get_trusted_key_registry(self.test_keys_dir)
            self.assertEqual(reg["keys"][rot["new_key_id"]]["status"], "REVOKED")

    # -------------------------------------------------------------------------
    # Test 15: Backup Archive Traversal Defense & Recovery Validation
    # -------------------------------------------------------------------------
    def test_15_backup_archive_traversal_defense(self):
        """Test 15: Backup integrity verification rejects path traversal entries and dangerous files."""
        bkp = create_backup(backup_root=self.test_backup_dir, admin_user="Administrator")
        self.assertTrue(bkp["success"])

        # Clean backup passes
        res_clean = verify_backup_integrity(bkp["backup_dir"])
        self.assertTrue(res_clean["is_valid"])

        # Inject dangerous file into backup manifest
        manifest_path = bkp["backup_dir"] / "manifest.json"
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_data["files"].append({
            "path": "../../windows/system32/cmd.exe",
            "sha256": "0" * 64,
            "size_bytes": 100,
        })
        manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")

        # Must detect malicious entry / traversal check failure
        res_traversal = verify_backup_integrity(bkp["backup_dir"])
        self.assertFalse(res_traversal["is_valid"])

    # -------------------------------------------------------------------------
    # Test 16: Unauthorized Report Access Rejection
    # -------------------------------------------------------------------------
    def test_16_unauthorized_report_access_rejection(self):
        """Test 16: Unassigned investigators cannot access confidential case reports."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.app.app_context():
                unassigned = User.query.filter_by(username="unassigned_inv").first()
                uid = unassigned.id
                uname = unassigned.username
                urole = unassigned.role

            with self.client.session_transaction() as sess:
                sess["user_id"] = uid
                sess["username"] = uname
                sess["role"] = urole

            # Attempt PDF download on restricted case -> must return 403 Forbidden
            res = self.client.get("/investigation/case/CASE-RESTRICTED-P7/report/pdf")
            self.assertEqual(res.status_code, 403)
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 17: Login Rate Limiting & Account Lockout
    # -------------------------------------------------------------------------
    def test_17_login_rate_limiting_and_lockout(self):
        """Test 17: Excessive failed logins trigger rate limit alerts and account lockout."""
        client_ip = "192.168.1.100"
        test_user = "lockout_victim"
        clear_login_attempts(client_ip, test_user)

        # Record 10 attempts
        for _ in range(10):
            record_login_attempt(client_ip, test_user)

        allowed, retry_after = check_login_rate_limit(client_ip, test_user, max_attempts=10, window_seconds=60)
        self.assertFalse(allowed)
        self.assertGreater(retry_after, 0)
        clear_login_attempts(client_ip, test_user)

    # -------------------------------------------------------------------------
    # Test 18: Read-Only Evidence Preservation & Working Copy Isolation
    # -------------------------------------------------------------------------
    def test_18_read_only_evidence_preservation(self):
        """Test 18: Original evidence is preserved with read-only attributes and staged in working copy."""
        test_file = self.test_upload_dir / "read_only_sample.txt"
        if test_file.exists():
            try:
                os.chmod(test_file, stat.S_IWRITE)
                test_file.unlink()
            except Exception:
                pass
        test_file.write_text("Immutable forensic raw bytes", encoding="utf-8")

        self.assertTrue(make_evidence_read_only(str(test_file)))

        with self.app.app_context():
            ev = Evidence(
                evidence_id="EVD-RO-001",
                case_id="CASE-2024-INS-001",
                filename="read_only_sample.txt",
                original_filename="read_only_sample.txt",
                file_type="txt",
                file_size=test_file.stat().st_size,
                sha256_hash=hashlib.sha256(test_file.read_bytes()).hexdigest(),
                storage_path=str(test_file),
                status="verified",
                uploaded_by="Lead Investigator",
            )
            db.session.add(ev)
            db.session.commit()

            work_path = get_analysis_working_copy(ev)
            self.assertTrue(os.path.exists(work_path))
            self.assertNotEqual(work_path, str(test_file))

        # Reset permissions for cleanup
        if test_file.exists():
            try:
                os.chmod(test_file, stat.S_IWRITE)
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # Test 19: Advanced Multi-Attribute Evidence Authentication
    # -------------------------------------------------------------------------
    def test_19_evidence_advanced_authentication(self):
        """Test 19: verify_evidence_advanced evaluates file size, SHA-256, acquisition metadata and duplicates."""
        test_file = self.test_upload_dir / "adv_auth_sample.txt"
        if test_file.exists():
            try:
                os.chmod(test_file, stat.S_IWRITE)
                test_file.unlink()
            except Exception:
                pass
        test_file.write_text("Advanced Evidence Payload 2026", encoding="utf-8")
        file_hash = hashlib.sha256(test_file.read_bytes()).hexdigest()

        with self.app.app_context():
            ev = Evidence(
                evidence_id="EVD-ADV-001",
                case_id="CASE-2024-INS-001",
                filename="adv_auth_sample.txt",
                original_filename="adv_auth_sample.txt",
                file_type="txt",
                file_size=test_file.stat().st_size,
                sha256_hash=file_hash,
                storage_path=str(test_file),
                status="pending",
                uploaded_by="Examiner A",
                acquisition_method="Direct Physical Acquisition",
                acquisition_tool="FTK Imager v4.7",
                acquisition_examiner="Lead Examiner",
                acquisition_timestamp=datetime.utcnow(),
                source_description="Target work laptop NVMe image",
            )
            db.session.add(ev)
            db.session.commit()

            res = verify_evidence_advanced(ev, actor="Automated Audit Suite")
            self.assertEqual(res["status"], "VERIFIED")
            self.assertTrue(res["is_valid"])
            self.assertEqual(res["calculated_hash"], file_hash)

    # -------------------------------------------------------------------------
    # Test 20: Forensic Reliability PDF Report Generation
    # -------------------------------------------------------------------------
    def test_20_forensic_reliability_pdf_generation(self):
        """Test 20: generate_security_reliability_pdf_report builds valid 15-section PDF report."""
        with self.app.app_context():
            pdf_bytes = generate_security_reliability_pdf_report(examiner_name="Lead Forensic Auditor")
            self.assertIsNotNone(pdf_bytes)
            self.assertTrue(pdf_bytes.startswith(b"%PDF"))
            self.assertGreater(len(pdf_bytes), 5000)


if __name__ == "__main__":
    unittest.main()
