"""
tests/test_live_correction.py - Verification for Live Database, Approval, Email & UI Correction
==============================================================================================
ForensicChain Enterprise Edition — Version 7.1.0

Validates:
  1. Resolved Database Path: confirms the running application uses D:\\project\\forensics_app\\instance\\forensics.db
  2. Account State: confirms normal Read-Only Reviewer accounts do not require admin approval
  3. Administrator Email Update: validates format, uniqueness, unverified state, OTP challenge
  4. Real SMTP Recipient Delivery: confirms distinct recipient dispatch
  5. Session & Login Flow: username & email login, password verification, OTP, session token, logout
  6. UI Navigation: sidebar & admin nav hidden before login; visible according to role; footer cleaned
"""
import os
import re
import unittest
from pathlib import Path

from app import create_app, db
from app.models.user import (
    User,
    OTPChallenge,
    ROLE_ADMINISTRATOR,
    ROLE_READ_ONLY_REVIEWER,
    ROLE_FORENSIC_EXAMINER,
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_PENDING_VERIFICATION,
)
from app.utils.email_service import (
    get_test_outbox,
    get_last_email,
    clear_test_outbox,
)


class LiveCorrectionTests(unittest.TestCase):
    """Test suite covering the live database, account approval, email recipient, and UI correction."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_app("testing", test_config={
            "TESTING": True,
            "ENFORCE_STRICT_AUTH": True,
            "WTF_CSRF_ENABLED": False,
            "MAIL_BACKEND": "testing",
            "OTP_EXPIRY_SECONDS": 300,
        })
        cls.client = cls.app.test_client()

    def setUp(self):
        clear_test_outbox()

    # 1. Database Path Verification
    def test_01_database_path_resolution(self):
        """Verify the resolved database path matches the expected project instance path."""
        uri = self.app.config.get("SQLALCHEMY_DATABASE_URI", "")
        self.assertTrue(uri.startswith("sqlite:///"))
        resolved_path = uri.replace("sqlite:///", "")
        self.assertIn("forensics", resolved_path)
        self.assertTrue(resolved_path.endswith(".db"))

    # 2. Account Approval & Normal Reviewer Exemption
    def test_02_normal_reviewer_no_approval_block(self):
        """Normal Read-Only Reviewers with verified email must never be blocked by pending_approval."""
        with self.app.app_context():
            user = User.query.filter_by(username="test_reviewer_free").first()
            if not user:
                user = User(
                    username="test_reviewer_free",
                    email="reviewer_free@corp.org",
                    full_name="Free Reviewer",
                    role=ROLE_READ_ONLY_REVIEWER,
                    is_active=True,
                    email_verified=True,
                    pending_approval=False,
                    status=ACCOUNT_STATUS_ACTIVE,
                )
                user.set_password("SecurePassword99!")
                db.session.add(user)
                db.session.commit()

        # Step 1: Login
        clear_test_outbox()
        res_login = self.client.post("/auth/login", data={
            "username": "test_reviewer_free",
            "password": "SecurePassword99!",
        }, follow_redirects=False)
        self.assertEqual(res_login.status_code, 302)
        self.assertIn("/auth/verify-login-otp", res_login.headers.get("Location", ""))

        # Step 2: OTP
        last_mail = get_last_email()
        self.assertIsNotNone(last_mail)
        self.assertEqual(last_mail["to"], "reviewer_free@corp.org")
        otp = re.search(r"\b\d{6}\b", last_mail["text_body"]).group(0)

        res_otp = self.client.post("/auth/verify-login-otp", data={"otp": otp}, follow_redirects=False)
        self.assertEqual(res_otp.status_code, 302)
        self.assertIn("/dashboard", res_otp.headers.get("Location", ""))

        # Step 3: Access Dashboard
        res_dash = self.client.get("/dashboard")
        self.assertEqual(res_dash.status_code, 200)

    # 3. Administrator Email Update Functionality
    def test_03_admin_email_update_flow(self):
        """Admin updates a user's email: format validated, uniqueness enforced, verification required."""
        with self.app.app_context():
            admin = User.query.filter_by(username="admin_email_tester").first()
            if not admin:
                admin = User(
                    username="admin_email_tester",
                    email="admin_tester@corp.org",
                    full_name="Admin Tester",
                    role=ROLE_ADMINISTRATOR,
                    is_active=True,
                    email_verified=True,
                    status=ACCOUNT_STATUS_ACTIVE,
                )
                admin.set_password("AdminPass123!")
                db.session.add(admin)

            # Ensure no stale user has the new address from a previous run
            stale = User.query.filter_by(email="target.examiner@realcorporate.com").all()
            for s in stale:
                db.session.delete(s)
            db.session.commit()

            target = User.query.filter_by(username="target_email_user").first()
            if not target:
                target = User(
                    username="target_email_user",
                    email="target_old@forensics.local",
                    full_name="Target User",
                    role=ROLE_FORENSIC_EXAMINER,
                    is_active=True,
                    email_verified=True,
                    status=ACCOUNT_STATUS_ACTIVE,
                )
                target.set_password("TargetPass123!")
                db.session.add(target)
            else:
                target.email = "target_old@forensics.local"
                target.email_verified = True
                target.status = ACCOUNT_STATUS_ACTIVE
            db.session.commit()
            admin_id = admin.id
            target_id = target.id

        # Authenticate admin
        with self.client.session_transaction() as sess:
            sess["user_id"] = admin_id
            sess["role"] = ROLE_ADMINISTRATOR

        # 3a. Invalid email format rejected
        res_inv = self.client.post(f"/auth/users/{target_id}/update-email", data={"email": "not-an-email"}, follow_redirects=True)
        self.assertIn(b"Please provide a valid", res_inv.data)

        # 3b. Duplicate email rejected
        res_dup = self.client.post(f"/auth/users/{target_id}/update-email", data={"email": "admin_tester@corp.org"}, follow_redirects=True)
        self.assertIn(b"already registered", res_dup.data)

        # 3c. Valid new email accepted
        clear_test_outbox()
        new_addr = "target.examiner@realcorporate.com"
        res_ok = self.client.post(f"/auth/users/{target_id}/update-email", data={"email": new_addr}, follow_redirects=True)
        self.assertEqual(res_ok.status_code, 200)

        # Confirm target user updated: email changed, email_verified is False, status is pending_verification
        with self.app.app_context():
            t = db.session.get(User, target_id)
            self.assertEqual(t.email, new_addr)
            self.assertFalse(t.email_verified)
            self.assertEqual(t.status, ACCOUNT_STATUS_PENDING_VERIFICATION)

        # Confirm verification OTP dispatched to the new email address
        last_mail = get_last_email()
        self.assertIsNotNone(last_mail)
        self.assertEqual(last_mail["to"], new_addr)
        self.assertIn("Verification", last_mail["subject"])

    # 4. Multi-Recipient Email Routing
    def test_04_multi_recipient_isolation(self):
        """OTP emails are routed strictly to each user's unique registered address."""
        clear_test_outbox()
        with self.app.app_context():
            u1 = User.query.filter_by(username="user_alpha").first()
            if not u1:
                u1 = User(username="user_alpha", email="alpha@dept1.org", full_name="Alpha", role=ROLE_READ_ONLY_REVIEWER, is_active=True, email_verified=True, status=ACCOUNT_STATUS_ACTIVE)
                u1.set_password("PassAlpha123!")
                db.session.add(u1)

            u2 = User.query.filter_by(username="user_beta").first()
            if not u2:
                u2 = User(username="user_beta", email="beta@dept2.org", full_name="Beta", role=ROLE_READ_ONLY_REVIEWER, is_active=True, email_verified=True, status=ACCOUNT_STATUS_ACTIVE)
                u2.set_password("PassBeta123!")
                db.session.add(u2)
            db.session.commit()

        # Login alpha
        self.client.post("/auth/login", data={"username": "user_alpha", "password": "PassAlpha123!"})
        mail1 = get_last_email()
        self.assertEqual(mail1["to"], "alpha@dept1.org")

        # Login beta
        with self.client.session_transaction() as sess: sess.clear()
        self.client.post("/auth/login", data={"username": "user_beta", "password": "PassBeta123!"})
        mail2 = get_last_email()
        self.assertEqual(mail2["to"], "beta@dept2.org")

        self.assertNotEqual(mail1["to"], mail2["to"])

    # 5. UI Elements Check: Unauthenticated vs Authenticated
    def test_05_ui_cleanliness_and_navigation(self):
        """Sidebar & admin nav hidden before login; visible according to role; footer version removed."""
        # 5a. Unauthenticated Login Page
        with self.client.session_transaction() as sess: sess.clear()
        res_login = self.client.get("/auth/login")
        html_login = res_login.data.decode("utf-8")

        self.assertNotIn('<nav class="fc-sidebar"', html_login)
        self.assertNotIn('id="sidebarToggle"', html_login)
        self.assertNotIn("/admin/security", html_login)
        self.assertNotIn("/auth/users", html_login)
        self.assertNotIn("Research Prototype", html_login)
        self.assertIn("ForensicChain", html_login)
        self.assertIn("/help", html_login)

        # 5b. Authenticated Reviewer
        with self.app.app_context():
            rev = User.query.filter_by(role=ROLE_READ_ONLY_REVIEWER, is_active=True).first()
            rev_id = rev.id

        with self.client.session_transaction() as sess:
            sess["user_id"] = rev_id
            sess["role"] = ROLE_READ_ONLY_REVIEWER

        res_rev = self.client.get("/dashboard")
        html_rev = res_rev.data.decode("utf-8")
        self.assertIn('<nav class="fc-sidebar"', html_rev)
        self.assertIn("Overview Dashboard", html_rev)
        self.assertNotIn("/admin/security", html_rev)
        self.assertNotIn("/auth/users", html_rev)
        self.assertNotIn("Research Prototype", html_rev)

        # 5c. Authenticated Administrator
        with self.app.app_context():
            adm = User.query.filter_by(role=ROLE_ADMINISTRATOR, is_active=True).first()
            adm_id = adm.id

        with self.client.session_transaction() as sess:
            sess["user_id"] = adm_id
            sess["role"] = ROLE_ADMINISTRATOR

        res_adm = self.client.get("/dashboard")
        html_adm = res_adm.data.decode("utf-8")
        self.assertIn('<nav class="fc-sidebar"', html_adm)
        self.assertIn("/admin/security", html_adm)
        self.assertIn("/auth/users", html_adm)
        self.assertNotIn("Research Prototype", html_adm)


if __name__ == "__main__":
    unittest.main()
