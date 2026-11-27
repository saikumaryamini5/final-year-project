"""
tests/test_data_isolation_and_blockchain_repair.py
===================================================
ForensicChain - Critical Backend, Data Isolation, Blockchain & Chat Repair Test Suite

Validates:
  1. Part 1: Blockchain Pagination (empty, 1 block, multi-page, invalid pages, per_page, len() fix)
  2. Part 2: Strict User Data Isolation (User A vs User B, dashboard stats, list filtering, direct URL 403 checks, Admin bypass)
  3. Part 3: Guided Forensic Chat Assistant (evidence-grounded Q&A, out-of-scope 'insufficient evidence', RBAC, reset)
  4. Part 4 & 5: Investigation Accuracy, Finding Taxonomy, Processing States & PDF Guard
"""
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
    ExportedReport,
)
from app.models.investigation import Investigation, InvestigationFinding
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.blockchain.ledger import LedgerBlock, CryptoLedger
from app.forensics.chat_assistant import query_forensic_evidence
from app.utils.file_utils import compute_sha256


class DataIsolationAndBlockchainRepairTests(unittest.TestCase):
    """Comprehensive test suite for Blockchain Pagination, User Isolation, Chatbox & Investigation Repair."""

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp(prefix="fc_test_repair_")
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
            full_name="Lead Investigator A",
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
            full_name="Lead Investigator B",
            role=ROLE_LEAD_INVESTIGATOR,
            is_active=True,
            email_verified=True,
            pending_approval=False,
            must_change_password=False,
        )
        self.user_b.set_password("InvestigatorPassB!123")

        db.session.add_all([self.admin, self.user_a, self.user_b])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _login(self, user: User):
        """Helper to simulate authenticated session with zero-trust token."""
        with self.client.session_transaction() as sess:
            sess["user_id"] = user.id
            sess["username"] = user.username
            sess["role"] = user.role
            sess["full_name"] = user.full_name
            sess["session_token"] = user.session_token or "test_sess_token"
            sess["csrf_token"] = "test_csrf_token"

    # =========================================================================
    # PART 1: BLOCKCHAIN PAGINATION TESTS
    # =========================================================================

    def test_01_blockchain_pagination_empty_and_genesis(self):
        """Verify ledger dashboard renders without TypeError on QueryPagination len()."""
        self._login(self.admin)
        res = self.client.get("/blockchain/")
        self.assertEqual(res.status_code, 200)
        # Check that page contains block count without crashing
        self.assertIn(b"Sequential Blockchain Blocks", res.data)
        self.assertIn(b"Blocks", res.data)

    def test_02_blockchain_pagination_multi_page(self):
        """Verify multi-page pagination with prev/next navigation."""
        self._login(self.admin)
        # Create 25 synthetic blocks
        for i in range(1, 26):
            CryptoLedger.append_block(
                evidence_id=f"EVD-PAG-{i}",
                action="created",
                performed_by="Test Runner",
                event_detail=f"Block {i} pagination test event"
            )

        # Page 1 with per_page=10
        res_p1 = self.client.get("/blockchain/?page=1&per_page=10")
        self.assertEqual(res_p1.status_code, 200)
        self.assertIn(b"Showing Page", res_p1.data)
        self.assertIn(b"Next", res_p1.data)

        # Page 2
        res_p2 = self.client.get("/blockchain/?page=2&per_page=10")
        self.assertEqual(res_p2.status_code, 200)
        self.assertIn(b"Prev", res_p2.data)

    def test_03_blockchain_pagination_invalid_page_numbers(self):
        """Verify graceful degradation when given invalid page arguments."""
        self._login(self.admin)
        for invalid_page in ["-1", "999999", "abc", "0", "!@#"]:
            res = self.client.get(f"/blockchain/?page={invalid_page}")
            self.assertEqual(res.status_code, 200)

    # =========================================================================
    # PART 2: STRICT USER DATA ISOLATION TESTS
    # =========================================================================

    def test_04_user_data_isolation_dashboard_counts(self):
        """Verify User A's cases and evidence do not appear on User B's dashboard."""
        # 1. User A creates Case and Evidence
        case_a = Investigation(
            case_id="CASE-A-001",
            title="Operation Alpha Secret",
            description="Confidential case owned by User A",
            status="active",
            severity="critical",
            investigation_type="Data Exfiltration",
            objective="Detect insider leak",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case_a)

        ev_a = Evidence(
            evidence_id="EVD-A-001",
            case_id="CASE-A-001",
            owner_id=self.user_a.id,
            filename="user_a_evidence.json",
            original_filename="user_a_evidence.json",
            file_type="json",
            file_size=1024,
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            status="verified",
            uploaded_by=self.user_a.username,
        )
        db.session.add(ev_a)
        db.session.commit()

        # 2. User B logs in and checks dashboard
        self._login(self.user_b)
        res_b = self.client.get("/dashboard")
        self.assertEqual(res_b.status_code, 200)

        # User B should see 0 cases and 0 evidence items
        self.assertNotIn(b"Operation Alpha Secret", res_b.data)
        self.assertNotIn(b"user_a_evidence.json", res_b.data)
        # Empty state call to action must be visible
        self.assertIn(b"Welcome to Your Forensic Intelligence Workspace", res_b.data)
        self.assertIn(b"Create First Investigation", res_b.data)

        # 3. User A logs in and sees their case
        self._login(self.user_a)
        res_a = self.client.get("/dashboard")
        self.assertEqual(res_a.status_code, 200)
        self.assertIn(b"Operation Alpha Secret", res_a.data)

    def test_05_user_data_isolation_list_views(self):
        """Verify /investigation/cases, /evidence/, and /reports/ filter out other users' data."""
        case_a = Investigation(
            case_id="CASE-A-002",
            title="Project Phoenix Leak",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case_a)

        ev_a = Evidence(
            evidence_id="EVD-A-002",
            case_id="CASE-A-002",
            owner_id=self.user_a.id,
            filename="phoenix_dump.csv",
            file_type="csv",
            file_size=512,
            sha256_hash="a" * 64,
            uploaded_by=self.user_a.username,
        )
        db.session.add(ev_a)
        db.session.commit()

        # User B checks case inventory
        self._login(self.user_b)
        res_cases = self.client.get("/investigation/cases")
        self.assertEqual(res_cases.status_code, 200)
        self.assertNotIn(b"Project Phoenix Leak", res_cases.data)

        # User B checks evidence inventory
        res_ev = self.client.get("/evidence/")
        self.assertEqual(res_ev.status_code, 200)
        self.assertNotIn(b"phoenix_dump.csv", res_ev.data)

        # User B checks reports
        res_rep = self.client.get("/reports/")
        self.assertEqual(res_rep.status_code, 200)
        self.assertNotIn(b"phoenix_dump.csv", res_rep.data)

    def test_06_user_data_isolation_direct_url_access_blocked(self):
        """Verify direct URL access by unauthorized user returns 403 Forbidden."""
        case_a = Investigation(
            case_id="CASE-A-003",
            title="Classified Operation",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case_a)

        ev_a = Evidence(
            evidence_id="EVD-A-003",
            case_id="CASE-A-003",
            owner_id=self.user_a.id,
            filename="secret.txt",
            file_type="txt",
            file_size=256,
            sha256_hash="b" * 64,
            uploaded_by=self.user_a.username,
        )
        db.session.add(ev_a)
        db.session.commit()

        # User B tries direct URL access
        self._login(self.user_b)

        # 1. /investigation/case/<case_id> -> 403
        res1 = self.client.get(f"/investigation/case/{case_a.case_id}")
        self.assertEqual(res1.status_code, 403)

        # 2. /evidence/<evidence_id> -> 403
        res2 = self.client.get(f"/evidence/{ev_a.evidence_id}")
        self.assertEqual(res2.status_code, 403)

        # 3. /evidence/<evidence_id>/download -> 403
        res3 = self.client.get(f"/evidence/{ev_a.evidence_id}/download")
        self.assertEqual(res3.status_code, 403)

        # 4. /reports/evidence/<evidence_id>/pdf -> 403
        res4 = self.client.get(f"/reports/evidence/{ev_a.evidence_id}/pdf")
        self.assertEqual(res4.status_code, 403)

        # 5. /analysis/case/<case_id> -> 403
        res5 = self.client.get(f"/analysis/case/{case_a.case_id}")
        self.assertEqual(res5.status_code, 403)

    def test_07_administrator_cross_tenant_access(self):
        """Verify Administrator can access any case or evidence across investigators."""
        case_a = Investigation(
            case_id="CASE-A-004",
            title="Investigator A Case",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case_a)
        db.session.commit()

        self._login(self.admin)
        res = self.client.get(f"/investigation/case/{case_a.case_id}")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Investigator A Case", res.data)

    # =========================================================================
    # PART 3: GUIDED FORENSIC CHAT ASSISTANT TESTS
    # =========================================================================

    def test_08_chat_grounded_real_evidence_query(self):
        """Verify chat assistant answers accurately based on real evidence file on disk."""
        # Create real physical evidence file
        chat_content = json.dumps([
            {
                "timestamp": "2026-05-10T14:30:00Z",
                "sender": "j_doe",
                "receiver": "competitor_rep@external.com",
                "message": "Here is the confidential payroll spreadsheet and master salary list."
            }
        ])
        test_file_path = os.path.join(self.temp_dir, "slack_export_test.json")
        with open(test_file_path, "w", encoding="utf-8") as f:
            f.write(chat_content)

        file_sha256 = compute_sha256(test_file_path)

        case = Investigation(
            case_id="CASE-CHAT-001",
            title="Payroll Exfiltration Inquiry",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case)

        ev = Evidence(
            evidence_id="EVD-CHAT-001",
            case_id="CASE-CHAT-001",
            owner_id=self.user_a.id,
            filename="slack_export_test.json",
            original_filename="slack_export_test.json",
            file_type="json",
            file_size=len(chat_content),
            sha256_hash=file_sha256,
            storage_path=test_file_path,
            status="verified",
            uploaded_by=self.user_a.username,
        )
        db.session.add(ev)
        db.session.commit()

        # Query via python engine
        result = query_forensic_evidence(
            case_id="CASE-CHAT-001",
            evidence_id="EVD-CHAT-001",
            query_text="Show suspicious messages",
            user=self.user_a
        )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["confidence"], "High")
        self.assertIn("confidential payroll spreadsheet", result["response"])
        self.assertTrue(len(result["quotes"]) > 0)
        self.assertEqual(result["sha256_hash"], file_sha256)

        # Query via API endpoint
        self._login(self.user_a)
        res_api = self.client.post("/analysis/api/chat", json={
            "case_id": "CASE-CHAT-001",
            "evidence_id": "EVD-CHAT-001",
            "message": "Find messages mentioning payroll"
        })
        self.assertEqual(res_api.status_code, 200)
        data = res_api.get_json()
        self.assertIn("payroll", data["response"].lower())

    def test_09_chat_out_of_scope_insufficient_evidence(self):
        """Verify chat assistant returns 'Insufficient evidence' when query is outside evidence scope."""
        chat_content = json.dumps([
            {"timestamp": "2026-05-10T10:00:00Z", "sender": "alice", "receiver": "bob", "message": "Good morning team, let's sync up on the sprint."}
        ])
        test_file_path = os.path.join(self.temp_dir, "general_chat.json")
        with open(test_file_path, "w", encoding="utf-8") as f:
            f.write(chat_content)

        case = Investigation(
            case_id="CASE-CHAT-002",
            title="General Workspace Review",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case)

        ev = Evidence(
            evidence_id="EVD-CHAT-002",
            case_id="CASE-CHAT-002",
            owner_id=self.user_a.id,
            filename="general_chat.json",
            original_filename="general_chat.json",
            file_type="json",
            file_size=len(chat_content),
            storage_path=test_file_path,
            sha256_hash=compute_sha256(test_file_path),
            uploaded_by=self.user_a.username,
        )
        db.session.add(ev)
        db.session.commit()

        # Ask about bitcoin wallet or offshore account (not present in evidence)
        result = query_forensic_evidence(
            case_id="CASE-CHAT-002",
            evidence_id="EVD-CHAT-002",
            query_text="Where is the offshore cryptocurrency wallet transferred?",
            user=self.user_a
        )
        self.assertIn("Insufficient evidence to determine this", result["response"])

    def test_10_chat_empty_case_handling(self):
        """Verify chat assistant warns if no evidence is linked to the investigation."""
        case = Investigation(
            case_id="CASE-EMPTY-001",
            title="Empty Case",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case)
        db.session.commit()

        result = query_forensic_evidence(
            case_id="CASE-EMPTY-001",
            evidence_id=None,
            query_text="Summarize key findings",
            user=self.user_a
        )
        self.assertIn("No evidence files are currently linked", result["response"])

    def test_11_chat_unauthorized_user_blocked(self):
        """Verify User B cannot query User A's case via the chat assistant."""
        case = Investigation(
            case_id="CASE-PRIVATE-A",
            title="User A Private Case",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
        )
        db.session.add(case)
        db.session.commit()

        result = query_forensic_evidence(
            case_id="CASE-PRIVATE-A",
            evidence_id=None,
            query_text="Summarize key findings",
            user=self.user_b
        )
        self.assertIn("Access Denied", result["response"])

    def test_12_chat_reset_endpoint(self):
        """Verify /analysis/api/reset-chat endpoint clears session conversation."""
        self._login(self.user_a)
        with self.client.session_transaction() as sess:
            sess["chat_history"] = [{"user_message": "Hello"}]

        res = self.client.post("/analysis/api/reset-chat")
        self.assertEqual(res.status_code, 200)

        with self.client.session_transaction() as sess:
            self.assertNotIn("chat_history", sess)

    # =========================================================================
    # PART 4 & 5: INVESTIGATION ACCURACY, TAXONOMY & PDF GUARD
    # =========================================================================

    def test_13_case_creation_with_objective_and_type(self):
        """Verify new case stores objective, investigation_type, owner_id, and processing_status."""
        self._login(self.user_a)
        res = self.client.post("/investigation/cases/new", data={
            "case_id": "CASE-SCOPE-001",
            "title": "Operation Citadel Shield",
            "investigation_type": "Data Exfiltration",
            "objective": "Verify whether source code was exfiltrated to external recipient",
            "severity": "high",
            "assigned_to": self.user_a.full_name,
            "description": "Initial suspicion of GitHub token leakage.",
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        case = Investigation.query.filter_by(case_id="CASE-SCOPE-001").first()
        self.assertIsNotNone(case)
        self.assertEqual(case.owner_id, self.user_a.id)
        self.assertEqual(case.investigation_type, "Data Exfiltration")
        self.assertEqual(case.objective, "Verify whether source code was exfiltrated to external recipient")
        self.assertEqual(case.processing_status, "Uploaded")

    def test_14_investigation_analysis_workflow_and_taxonomy(self):
        """Verify end-to-end analysis verifies SHA-256 baseline and creates categorized findings."""
        # Create test evidence file
        content = json.dumps([
            {"timestamp": "2026-05-10T23:45:00Z", "sender": "bad_actor", "receiver": "ext@evil.corp", "message": "Bypassing corporate firewall to leak customer database."}
        ])
        test_path = os.path.join(self.temp_dir, "exfil_evidence.json")
        with open(test_path, "w", encoding="utf-8") as f:
            f.write(content)

        file_sha256 = compute_sha256(test_path)

        case = Investigation(
            case_id="CASE-WORKFLOW-001",
            title="Database Exfiltration Test",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
            processing_status="Uploaded",
        )
        db.session.add(case)

        ev = Evidence(
            evidence_id="EVD-WORKFLOW-001",
            case_id="CASE-WORKFLOW-001",
            owner_id=self.user_a.id,
            filename="exfil_evidence.json",
            original_filename="exfil_evidence.json",
            file_type="json",
            file_size=len(content),
            storage_path=test_path,
            sha256_hash=file_sha256,
            status="pending",
            uploaded_by=self.user_a.username,
        )
        db.session.add(ev)
        db.session.commit()

        # Run analysis as User A
        self._login(self.user_a)
        res = self.client.post(f"/investigation/case/{case.case_id}/analyze", follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        # Refresh case
        case = Investigation.query.filter_by(case_id="CASE-WORKFLOW-001").first()
        self.assertEqual(case.processing_status, "Completed")

        # Check findings categorized according to taxonomy
        findings = case.findings.all()
        self.assertTrue(len(findings) >= 2)

        finding_types = [f.finding_type for f in findings]
        self.assertIn("observed_fact", finding_types)
        self.assertIn("suspicious_indicator", finding_types)

        # Confirm evidence status updated to verified
        ev_refreshed = Evidence.query.filter_by(evidence_id="EVD-WORKFLOW-001").first()
        self.assertEqual(ev_refreshed.status, "verified")

    def test_15_pdf_report_guard(self):
        """Verify PDF export is guarded and blocked when no evidence is linked or analysis not run."""
        case = Investigation(
            case_id="CASE-UNANALYZED-001",
            title="Unanalyzed Case",
            owner_id=self.user_a.id,
            created_by=self.user_a.username,
            assigned_to=self.user_a.full_name,
            processing_status="Uploaded",
        )
        db.session.add(case)
        db.session.commit()

        self._login(self.user_a)
        res = self.client.get(f"/investigation/case/{case.case_id}/report/pdf", follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        # Should redirect back with warning
        self.assertIn(b"Cannot generate report", res.data)


if __name__ == "__main__":
    unittest.main()
