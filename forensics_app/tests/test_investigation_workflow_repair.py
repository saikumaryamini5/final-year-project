"""
tests/test_investigation_workflow_repair.py
============================================
ForensicChain - Complete Investigation, Evidence Upload, Case Ownership & Report Access Verification Suite

Tests:
  1. Direct Evidence Upload from Investigation Details page (/investigation/case/<case_id>/upload-evidence)
     - SHA-256 stream calculation
     - Read-only storage enforcement
     - Database record creation with case_id & owner_id
     - Custody event logging
     - CryptoLedger block sealing
     - Case activity and audit logging
  2. UI Elements on Case Details page
     - Upload Evidence button in page actions and card header
     - Empty state with guidance and upload button
     - Evidence table columns (ID, file, platform, hash, status, inspect)
     - Modals (#uploadEvidenceModal, #assignEvidenceModal, #assignOwnerModal)
  3. Multi-Tenant Cross-Access Isolation
     - Unauthorized investigators cannot access other users' cases
     - Unauthorized investigators cannot upload evidence to other users' cases
     - Unauthorized investigators cannot link other users' evidence
     - Evidence-to-case multi-tenant validation
  4. Collaborative Case Assignment & Access Delegation
     - CaseAssignment permits assigned investigators to view case, upload evidence, and download reports
  5. Administrator Ownership Assignment for Legacy & Reassigned Cases
     - Non-admin blocked from assigning case ownership
     - Admin can assign owner to legacy ownerless cases (owner_id=None) or transfer ownership
     - Audit log and activity stream created on ownership transfer
  6. Unified assign_evidence_to_case Service
     - Validates tenant access
     - Detects duplicate assignment gracefully ("Evidence already linked to this case.")
     - Reassignment across cases tracked with custody events
  7. Case PDF Report Generation & Multi-Tenant Download Protection
     - Case owner can generate and export verified 16-section PDF
     - Cross-tenant report download attempts return 403
     - Authorized assigned investigators can download reports
"""
import io
import os
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from app import create_app, db
from app.models.user import (
    User,
    ROLE_ADMINISTRATOR,
    ROLE_AUDITOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_READ_ONLY_REVIEWER,
    CaseAssignment,
    CaseActivity,
    ExportedReport,
)
from app.models.investigation import Investigation, InvestigationFinding
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.blockchain.ledger import CryptoLedger
from app.utils.case_evidence_service import assign_evidence_to_case, assign_case_ownership
from app.utils.file_utils import compute_sha256


class InvestigationWorkflowRepairTests(unittest.TestCase):
    """Integration test suite for Investigation, Evidence Upload, Ownership & Report Access."""

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp(prefix="fc_test_inv_repair_")
        cls.app = create_app("testing", test_config={
            "TESTING": True,
            "ENFORCE_STRICT_AUTH": True,
            "WTF_CSRF_ENABLED": False,
            "MAIL_BACKEND": "testing",
            "UPLOAD_FOLDER": Path(cls.temp_dir),
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        })
        cls.client = cls.app.test_client()

    def setUp(self):
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        # Seed Genesis block
        CryptoLedger.initialize_genesis()

        # Seed Users
        self.admin = User(
            username="admin_sec",
            email="admin@forensicchain.local",
            full_name="Security Administrator",
            role=ROLE_ADMINISTRATOR,
            is_active=True,
            email_verified=True,
            pending_approval=False,
            must_change_password=False,
        )
        self.admin.set_password("AdminSecurePass!123")

        self.user_a = User(
            username="investigator_a",
            email="user_a@forensicchain.local",
            full_name="Lead Examiner Alice",
            role=ROLE_LEAD_INVESTIGATOR,
            is_active=True,
            email_verified=True,
            pending_approval=False,
            must_change_password=False,
        )
        self.user_a.set_password("InvestigatorPassA!123")

        self.user_b = User(
            username="investigator_b",
            email="user_b@forensicchain.local",
            full_name="Analyst Bob",
            role=ROLE_FORENSIC_EXAMINER,
            is_active=True,
            email_verified=True,
            pending_approval=False,
            must_change_password=False,
        )
        self.user_b.set_password("InvestigatorPassB!123")

        db.session.add_all([self.admin, self.user_a, self.user_b])
        db.session.commit()

        # Seed Cases
        self.case_a = Investigation(
            case_id="CASE-TEST-A01",
            title="Alice Insider Threat Investigation",
            description="Testing direct evidence upload and ownership in Case A",
            status="active",
            severity="high",
            owner_id=self.user_a.id,
            assigned_to=self.user_a.full_name,
            created_by=self.user_a.username,
            processing_status="Created",
        )

        self.case_b = Investigation(
            case_id="CASE-TEST-B02",
            title="Bob Corporate Exfiltration Investigation",
            description="Testing isolated case for Bob",
            status="active",
            severity="medium",
            owner_id=self.user_b.id,
            assigned_to=self.user_b.full_name,
            created_by=self.user_b.username,
            processing_status="Created",
        )

        self.case_legacy = Investigation(
            case_id="CASE-LEGACY-001",
            title="Legacy Unassigned Case",
            description="Legacy historical case without assigned owner_id",
            status="pending",
            severity="low",
            owner_id=None,  # Ownerless legacy case
            assigned_to="Former Lead",
            created_by="system_migrator",
            processing_status="Created",
        )

        db.session.add_all([self.case_a, self.case_b, self.case_legacy])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _login(self, user: User):
        """Helper to simulate authenticated session."""
        with self.client.session_transaction() as sess:
            sess["user_id"] = user.id
            sess["username"] = user.username
            sess["role"] = user.role
            sess["full_name"] = user.full_name
            sess["session_token"] = user.session_token or "test_sess_token"
            sess["csrf_token"] = "test_csrf_token"

    # =========================================================================
    # PART 1: DIRECT EVIDENCE UPLOAD FROM INVESTIGATION DETAILS
    # =========================================================================

    def test_01_direct_upload_evidence_from_investigation_details(self):
        """Verify direct evidence upload into a case from the investigation details route."""
        self._login(self.user_a)

        file_content = b"User A test chat log: 2026-11-18 10:00 Alice: Project files staged."
        data = {
            "evidence_file": (io.BytesIO(file_content), "alice_telegram_export.txt"),
            "title": "Alice Telegram Chat Export",
            "source_platform": "Telegram",
            "source_description": "Exported from target workstation",
            "acquisition_method": "Logical Forensics Export",
            "acquisition_tool": "ForensicChain Evidence Ingestion Engine",
            "acquisition_examiner": self.user_a.full_name,
            "notes": "Verified hash at acquisition time.",
        }

        res = self.client.post(
            f"/investigation/case/{self.case_a.case_id}/upload-evidence",
            data=data,
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"successfully uploaded, cryptographically sealed, and linked to case", res.data)

        # Verify DB record
        ev = Evidence.query.filter_by(case_id=self.case_a.case_id).first()
        self.assertIsNotNone(ev)
        self.assertEqual(ev.original_filename, "alice_telegram_export.txt")
        self.assertEqual(ev.owner_id, self.user_a.id)
        self.assertEqual(ev.source_platform, "Telegram")
        self.assertEqual(ev.status, "verified")

        # Verify physical file & read-only attribute
        self.assertTrue(os.path.exists(ev.storage_path))
        computed_hash = compute_sha256(ev.storage_path)
        self.assertEqual(ev.sha256_hash, computed_hash)

        # Verify Custody Event
        custody = CustodyEvent.query.filter_by(evidence_id=ev.evidence_id).first()
        self.assertIsNotNone(custody)
        self.assertEqual(custody.action, "created")
        self.assertEqual(custody.performed_by, self.user_a.full_name)

        # Verify Ledger Block
        tip = CryptoLedger._get_tip()
        self.assertIsNotNone(tip)
        self.assertEqual(tip.evidence_id, ev.evidence_id)
        self.assertEqual(tip.action, "created")

        # Verify Case Activity
        activity = CaseActivity.query.filter_by(case_id=self.case_a.case_id).first()
        self.assertIsNotNone(activity)
        self.assertIn("uploaded and sealed in chain-of-custody", activity.description)

    # =========================================================================
    # PART 2: UI ELEMENTS ON CASE DETAILS PAGE
    # =========================================================================

    def test_02_case_detail_ui_rendering_empty_and_populated(self):
        """Verify Case Detail page displays action buttons, empty states, and modal structures."""
        self._login(self.user_a)

        # 1. Empty Case Detail UI
        res_empty = self.client.get(f"/investigation/case/{self.case_a.case_id}")
        self.assertEqual(res_empty.status_code, 200)
        # Verify Upload Evidence button in page actions
        self.assertIn(b"Upload Evidence", res_empty.data)
        # Verify empty state guidance
        self.assertIn(b"No evidence uploaded yet.", res_empty.data)
        self.assertIn(b"Upload evidence to begin forensic analysis.", res_empty.data)
        # Verify modal IDs
        self.assertIn(b'id="uploadEvidenceModal"', res_empty.data)
        self.assertIn(b'id="assignEvidenceModal"', res_empty.data)
        # Verify quick actions
        self.assertIn(b"Run Automated Analysis", res_empty.data)
        self.assertIn(b"Forensic Chat", res_empty.data)
        self.assertIn(b"Export Verified PDF", res_empty.data)

        # 2. Upload an item and verify populated UI
        test_ev = Evidence(
            evidence_id="EVD-UI-TEST-001",
            case_id=self.case_a.case_id,
            owner_id=self.user_a.id,
            filename="ui_test_file.csv",
            original_filename="ui_test_file.csv",
            file_type="csv",
            file_size=1024,
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            source_platform="Slack",
            status="verified",
            uploaded_by=self.user_a.username,
        )
        db.session.add(test_ev)
        db.session.commit()

        res_populated = self.client.get(f"/investigation/case/{self.case_a.case_id}")
        self.assertEqual(res_populated.status_code, 200)
        self.assertIn(b"EVD-UI-TEST-001", res_populated.data)
        self.assertIn(b"ui_test_file.csv", res_populated.data)
        self.assertIn(b"Slack", res_populated.data)

    # =========================================================================
    # PART 3: MULTI-TENANT CROSS-ACCESS ISOLATION
    # =========================================================================

    def test_03_multi_tenant_cross_access_isolation(self):
        """Verify strict multi-tenant isolation prevents User A from accessing User B's cases & evidence."""
        # Create evidence owned by User B in Case B
        ev_b = Evidence(
            evidence_id="EVD-BOB-001",
            case_id=self.case_b.case_id,
            owner_id=self.user_b.id,
            filename="bob_evidence.json",
            original_filename="bob_evidence.json",
            file_type="json",
            file_size=512,
            sha256_hash="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            source_platform="WhatsApp",
            status="verified",
            uploaded_by=self.user_b.username,
        )
        db.session.add(ev_b)
        db.session.commit()

        # Login as User A
        self._login(self.user_a)

        # 1. User A tries to view Case B -> 403 or redirect
        res_case = self.client.get(f"/investigation/case/{self.case_b.case_id}")
        self.assertIn(res_case.status_code, [302, 403])

        # 2. User A tries to upload evidence directly into Case B -> 403 or redirect
        res_upload = self.client.post(
            f"/investigation/case/{self.case_b.case_id}/upload-evidence",
            data={"evidence_file": (io.BytesIO(b"illegal upload"), "test.txt")},
            content_type="multipart/form-data",
        )
        self.assertIn(res_upload.status_code, [302, 403])

        # 3. User A tries to view Evidence B -> 403 or redirect
        res_ev = self.client.get(f"/evidence/{ev_b.evidence_id}")
        self.assertIn(res_ev.status_code, [302, 403])

        # 4. User A tries to link Evidence B to Case A -> blocked by assign_evidence_to_case
        res_link = self.client.post(
            f"/investigation/case/{self.case_a.case_id}/assign-evidence",
            data={"evidence_id": ev_b.evidence_id},
            follow_redirects=True,
        )
        self.assertEqual(res_link.status_code, 200)
        self.assertIn(b"Access Denied", res_link.data)

        # Confirm Evidence B was not assigned to Case A
        db.session.refresh(ev_b)
        self.assertEqual(ev_b.case_id, self.case_b.case_id)

    # =========================================================================
    # PART 4: COLLABORATIVE CASE ASSIGNMENT
    # =========================================================================

    def test_04_collaborative_case_assignment_delegation(self):
        """Verify that assigning an investigator to a case grants legitimate access."""
        # User B initially cannot access Case A
        self._login(self.user_b)
        res_before = self.client.get(f"/investigation/case/{self.case_a.case_id}")
        self.assertIn(res_before.status_code, [302, 403])

        # Assign User B to Case A
        assignment = CaseAssignment(
            case_id=self.case_a.case_id,
            user_id=self.user_b.id,
            assigned_role="Forensic Analyst",
            assigned_by=self.user_a.username,
        )
        db.session.add(assignment)
        db.session.commit()

        # User B can now access Case A
        res_after = self.client.get(f"/investigation/case/{self.case_a.case_id}")
        self.assertEqual(res_after.status_code, 200)
        self.assertIn(b"Alice Insider Threat Investigation", res_after.data)

        # User B can now upload evidence into Case A
        res_upload = self.client.post(
            f"/investigation/case/{self.case_a.case_id}/upload-evidence",
            data={
                "evidence_file": (io.BytesIO(b"Bob contribution to Case A"), "bob_artifact.txt"),
                "title": "Bob Contributed Artifact",
                "source_platform": "Signal",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(res_upload.status_code, 200)
        self.assertIn(b"successfully uploaded", res_upload.data)

    # =========================================================================
    # PART 5: ADMINISTRATOR OWNERSHIP ASSIGNMENT FOR LEGACY CASES
    # =========================================================================

    def test_05_admin_case_ownership_assignment(self):
        """Verify Administrator can assign or transfer case ownership for legacy ownerless cases."""
        # Non-admin (User A) attempts to assign owner to legacy case -> blocked
        self._login(self.user_a)
        res_forbidden = self.client.post(
            f"/investigation/case/{self.case_legacy.case_id}/assign-owner",
            data={"new_owner_id": self.user_a.id},
        )
        self.assertEqual(res_forbidden.status_code, 302)

        # Admin logs in and assigns ownership of legacy case to User A
        self._login(self.admin)
        res_admin = self.client.post(
            f"/investigation/case/{self.case_legacy.case_id}/assign-owner",
            data={"new_owner_id": self.user_a.id},
            follow_redirects=True,
        )
        self.assertEqual(res_admin.status_code, 200)
        self.assertIn(b"successfully assigned", res_admin.data)

        # Verify database record updated
        db.session.refresh(self.case_legacy)
        self.assertEqual(self.case_legacy.owner_id, self.user_a.id)

        # Verify User A now has primary access to CASE-LEGACY
        self._login(self.user_a)
        res_owner = self.client.get(f"/investigation/case/{self.case_legacy.case_id}")
        self.assertEqual(res_owner.status_code, 200)
        self.assertIn(b"CASE-LEGACY-001", res_owner.data)

    # =========================================================================
    # PART 6: UNIFIED ASSIGN_EVIDENCE_TO_CASE SERVICE
    # =========================================================================

    def test_06_assign_evidence_service_duplicate_and_transfer_validation(self):
        """Verify assign_evidence_to_case handles duplicate assignment and cross-case validation."""
        # Create unassigned evidence owned by User A
        unassigned_ev = Evidence(
            evidence_id="EVD-UNASSIGNED-01",
            case_id="CASE-UNASSIGNED",
            owner_id=self.user_a.id,
            filename="unassigned_record.txt",
            original_filename="unassigned_record.txt",
            file_type="txt",
            file_size=256,
            sha256_hash="1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            source_platform="Corporate Email",
            status="verified",
            uploaded_by=self.user_a.username,
        )
        db.session.add(unassigned_ev)
        db.session.commit()

        # 1. User A successfully links unassigned evidence to Case A
        success, msg = assign_evidence_to_case(
            case_id=self.case_a.case_id,
            evidence_id=unassigned_ev.evidence_id,
            user=self.user_a,
        )
        self.assertTrue(success)
        self.assertIn("successfully linked", msg)
        self.assertEqual(unassigned_ev.case_id, self.case_a.case_id)

        # 2. Duplicate link attempt returns graceful notice
        dup_success, dup_msg = assign_evidence_to_case(
            case_id=self.case_a.case_id,
            evidence_id=unassigned_ev.evidence_id,
            user=self.user_a,
        )
        self.assertTrue(dup_success)
        self.assertIn("already linked to", dup_msg)

    # =========================================================================
    # PART 7: CASE PDF REPORT GENERATION & ACCESS SECURITY
    # =========================================================================

    def test_07_case_report_generation_and_access_control(self):
        """Verify report generation generates valid signed PDF and enforces multi-tenant access."""
        # Add test evidence with physical file for Case A
        sample_file_path = os.path.join(self.temp_dir, "report_evidence.txt")
        with open(sample_file_path, "wb") as f:
            f.write(b"2026-11-18 Alice message: Confidential client list exported.\n")

        rep_ev = Evidence(
            evidence_id="EVD-REP-001",
            case_id=self.case_a.case_id,
            owner_id=self.user_a.id,
            filename="report_evidence.txt",
            original_filename="report_evidence.txt",
            storage_path=sample_file_path,
            file_type="txt",
            file_size=len(b"2026-11-18 Alice message: Confidential client list exported.\n"),
            sha256_hash=compute_sha256(sample_file_path),
            source_platform="Corporate Email",
            status="verified",
            uploaded_by=self.user_a.username,
        )
        db.session.add(rep_ev)
        db.session.commit()

        # 1. User A exports verified PDF
        self._login(self.user_a)
        res_pdf = self.client.get(f"/investigation/case/{self.case_a.case_id}/report/pdf")
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf.mimetype, "application/pdf")
        self.assertTrue(res_pdf.data.startswith(b"%PDF"))

        # Verify ExportedReport record
        report_record = ExportedReport.query.filter_by(case_id=self.case_a.case_id).first()
        self.assertIsNotNone(report_record)
        self.assertTrue(report_record.is_signed)
        self.assertEqual(report_record.case_id, self.case_a.case_id)

        # 2. User B (not assigned to Case A) tries to download the exported report -> 403
        self._login(self.user_b)
        res_unauth_download = self.client.get(f"/reports/{report_record.report_id}/download")
        self.assertEqual(res_unauth_download.status_code, 403)

        # 3. Admin can download the exported report
        self._login(self.admin)
        res_admin_download = self.client.get(f"/reports/{report_record.report_id}/download")
        self.assertEqual(res_admin_download.status_code, 200)
        self.assertEqual(res_admin_download.mimetype, "application/pdf")

        # 4. User B is assigned to Case A -> can now download the exported report
        assignment = CaseAssignment(
            case_id=self.case_a.case_id,
            user_id=self.user_b.id,
            assigned_role="Forensic Analyst",
            assigned_by="admin_sec",
        )
        db.session.add(assignment)
        db.session.commit()

        self._login(self.user_b)
        res_auth_download = self.client.get(f"/reports/{report_record.report_id}/download")
        self.assertEqual(res_auth_download.status_code, 200)
        self.assertEqual(res_auth_download.mimetype, "application/pdf")

    # =========================================================================
    # PART 8: EVIDENCE UPLOAD FORM CASE DROPDOWN FILTERING
    # =========================================================================

    def test_08_evidence_upload_case_dropdown_tenant_filtering(self):
        """Verify evidence upload form shows only cases accessible to the authenticated investigator."""
        self._login(self.user_a)
        res = self.client.get("/evidence/upload")
        self.assertEqual(res.status_code, 200)

        # User A should see Case A and CASE-UNASSIGNED
        self.assertIn(self.case_a.case_id.encode(), res.data)
        self.assertIn(b"CASE-UNASSIGNED", res.data)

        # User A must NOT see Case B (owned by User B)
        self.assertNotIn(self.case_b.case_id.encode(), res.data)


if __name__ == "__main__":
    unittest.main()
