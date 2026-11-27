"""
tests/test_final_stabilization.py - Final Stabilization, Account Lifecycle & UX Verification
=============================================================================================
Cybersecurity Digital Forensics Investigation Platform — Version 7.1.0

Automated test suite verifying:
  1. Normal user registration -> Email OTP verification -> Automatic Active status (no admin approval needed)
  2. Multi-recipient email delivery: distinct users receive OTPs at their distinct respective addresses
  3. Login flexibility: dual support for login by username or registered email address
  4. Access control: strict rejection of suspended and rejected accounts
  5. Administrator account management: approve, reject, suspend, activate, unlock
  6. Non-admin privilege enforcement on user management endpoints
  7. In-application Help & User Guide (/help) accessibility and content
  8. Static & rendered UI validation: zero internal development 'Phase' labels in templates
  9. Admin recovery CLI utility (manage_admin.py) functionality
"""
import os
import re
import shutil
import subprocess
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from app import create_app, db
from app.models.user import (
    User,
    OTPChallenge,
    PasswordResetToken,
    ROLE_ADMINISTRATOR,
    ROLE_LEAD_INVESTIGATOR,
    ROLE_FORENSIC_EXAMINER,
    ROLE_AUDITOR,
    ROLE_READ_ONLY_REVIEWER,
    ACCOUNT_STATUS_ACTIVE,
    ACCOUNT_STATUS_PENDING_VERIFICATION,
    ACCOUNT_STATUS_SUSPENDED,
    ACCOUNT_STATUS_REJECTED,
)
from app.utils.email_service import (
    get_test_outbox,
    get_last_email,
    clear_test_outbox,
)
from werkzeug.security import generate_password_hash


class FinalStabilizationTests(unittest.TestCase):
    """End-to-end validation for final application stabilization, account lifecycle, and UX."""

    @classmethod
    def setUpClass(cls):
        cls.test_db_path = Path(__file__).resolve().parent / "test_final_stabilization.db"
        cls.test_upload_dir = Path(__file__).resolve().parent / "test_final_uploads"

        if cls.test_db_path.exists():
            try:
                cls.test_db_path.unlink()
            except Exception:
                pass

        if cls.test_upload_dir.exists():
            shutil.rmtree(cls.test_upload_dir, ignore_errors=True)
        cls.test_upload_dir.mkdir(parents=True, exist_ok=True)

        os.environ["DATABASE_URL"] = f"sqlite:///{cls.test_db_path.as_posix()}"
        os.environ["FLASK_ENV"] = "testing"

        cls.app = create_app("testing", test_config={
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{cls.test_db_path.as_posix()}",
            "TESTING": True,
            "UPLOAD_FOLDER": cls.test_upload_dir,
            "WTF_CSRF_ENABLED": False,
            "ENFORCE_STRICT_AUTH": False,
            "MAIL_BACKEND": "testing",
            "OTP_EXPIRY_SECONDS": 300,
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

        if cls.test_upload_dir.exists():
            shutil.rmtree(cls.test_upload_dir, ignore_errors=True)

    def setUp(self):
        clear_test_outbox()
        with self.client.session_transaction() as sess:
            sess.clear()

    # -------------------------------------------------------------------------
    # Test 1: Normal Registration -> Email OTP -> Automatically Active
    # -------------------------------------------------------------------------
    def test_01_normal_registration_auto_active_after_otp(self):
        """User registers, receives OTP at their own email, enters OTP, and becomes Active immediately."""
        clear_test_outbox()
        reg_payload = {
            "full_name": "Standard Investigator",
            "username": "investigator_auto",
            "email": "investigator_auto@corp.local",
            "password": "SecurePassword123!",
            "confirm_password": "SecurePassword123!",
        }
        res = self.client.post("/auth/register", data=reg_payload, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        # Check user created in database with pending_verification and pending_approval=False
        with self.app.app_context():
            user = User.query.filter_by(username="investigator_auto").first()
            self.assertIsNotNone(user)
            self.assertEqual(user.status, ACCOUNT_STATUS_PENDING_VERIFICATION)
            self.assertFalse(user.pending_approval)
            self.assertFalse(user.email_verified)
            self.assertEqual(user.role, ROLE_READ_ONLY_REVIEWER)

        # Check that OTP email was dispatched specifically to investigator_auto@corp.local
        outbox = get_test_outbox()
        self.assertGreaterEqual(len(outbox), 1)
        last_email = get_last_email()
        self.assertEqual(last_email["to"], "investigator_auto@corp.local")
        self.assertIn("Verification Code", last_email["subject"])
        self.assertIn("otp_code", last_email)
        otp = last_email["otp_code"]

        # Post OTP to verify email
        verify_res = self.client.post("/auth/verify-email", data={
            "email": "investigator_auto@corp.local",
            "otp": otp,
        }, follow_redirects=True)
        self.assertEqual(verify_res.status_code, 200)
        self.assertIn(b"Email verified successfully! Your account is now active", verify_res.data)

        # Check database: user is now ACTIVE and pending_approval is FALSE
        with self.app.app_context():
            user = User.query.filter_by(username="investigator_auto").first()
            self.assertTrue(user.email_verified)
            self.assertEqual(user.status, ACCOUNT_STATUS_ACTIVE)
            self.assertFalse(user.pending_approval)
            self.assertEqual(user.lifecycle_status, "Active")

        # Verify user can log in immediately: Step 1 (Credentials)
        clear_test_outbox()
        login_res = self.client.post("/auth/login", data={
            "username": "investigator_auto",
            "password": "SecurePassword123!",
        }, follow_redirects=True)
        self.assertEqual(login_res.status_code, 200)
        # Should NOT say "pending approval"
        self.assertNotIn(b"pending approval", login_res.data)
        self.assertIn(b"Two-Step Verification", login_res.data)

        # Step 2: Login OTP entered
        login_otp_email = get_last_email()
        self.assertEqual(login_otp_email["to"], "investigator_auto@corp.local")
        login_otp = login_otp_email["otp_code"]

        step2_res = self.client.post("/auth/verify-login-otp", data={
            "otp_code": login_otp,
        }, follow_redirects=True)
        self.assertEqual(step2_res.status_code, 200)
        self.assertIn(b"Overview Dashboard", step2_res.data)

    # -------------------------------------------------------------------------
    # Test 2: Multi-Recipient Email Delivery (Distinct Users Receive Separate OTPs)
    # -------------------------------------------------------------------------
    def test_02_multi_recipient_email_delivery_isolation(self):
        """Distinct users receive emails addressed strictly to their own registered email addresses."""
        clear_test_outbox()

        # Register User Alpha
        alpha_payload = {
            "full_name": "Alpha Examiner",
            "username": "examiner_alpha",
            "email": "alpha.examiner@forensics-net.org",
            "password": "AlphaPassword123!",
            "confirm_password": "AlphaPassword123!",
        }
        self.client.post("/auth/register", data=alpha_payload, follow_redirects=True)
        email_alpha = get_last_email()
        self.assertEqual(email_alpha["to"], "alpha.examiner@forensics-net.org")
        alpha_otp = email_alpha["otp_code"]

        # Register User Beta
        beta_payload = {
            "full_name": "Beta Analyst",
            "username": "analyst_beta",
            "email": "beta.analyst@cyberdefense-corp.io",
            "password": "BetaPassword123!",
            "confirm_password": "BetaPassword123!",
        }
        self.client.post("/auth/register", data=beta_payload, follow_redirects=True)
        email_beta = get_last_email()
        self.assertEqual(email_beta["to"], "beta.analyst@cyberdefense-corp.io")
        beta_otp = email_beta["otp_code"]

        # Confirm different addresses received different OTPs
        self.assertNotEqual(email_alpha["to"], email_beta["to"])
        self.assertNotEqual(alpha_otp, beta_otp)

        outbox = get_test_outbox()
        recipients = [msg["to"] for msg in outbox]
        self.assertIn("alpha.examiner@forensics-net.org", recipients)
        self.assertIn("beta.analyst@cyberdefense-corp.io", recipients)

        # Verify both emails
        self.client.post("/auth/verify-email", data={
            "email": "alpha.examiner@forensics-net.org",
            "otp_code": alpha_otp,
        })
        self.client.post("/auth/verify-email", data={
            "email": "beta.analyst@cyberdefense-corp.io",
            "otp_code": beta_otp,
        })

        # Test login OTP routing for Beta
        clear_test_outbox()
        self.client.post("/auth/login", data={
            "username": "analyst_beta",
            "password": "BetaPassword123!",
        })
        beta_login_mail = get_last_email()
        self.assertEqual(beta_login_mail["to"], "beta.analyst@cyberdefense-corp.io")

        # Test password reset email routing for Alpha
        clear_test_outbox()
        self.client.post("/auth/forgot-password", data={
            "email": "alpha.examiner@forensics-net.org",
        })
        alpha_reset_mail = get_last_email()
        self.assertEqual(alpha_reset_mail["to"], "alpha.examiner@forensics-net.org")
        self.assertIn("Password Reset Instructions", alpha_reset_mail["subject"])

    # -------------------------------------------------------------------------
    # Test 3: Dual Login Support: Username vs Registered Email
    # -------------------------------------------------------------------------
    def test_03_login_with_username_and_email(self):
        """User can initiate login using either their username or their email address."""
        with self.app.app_context():
            user = User(
                username="dual_login_user",
                email="dual_login@investigation.org",
                password_hash=generate_password_hash("DualLoginSecure99!"),
                full_name="Dual Login Tester",
                role=ROLE_FORENSIC_EXAMINER,
                is_active=True,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_ACTIVE,
            )
            db.session.add(user)
            db.session.commit()

        # 3a. Login via Username
        clear_test_outbox()
        res_user = self.client.post("/auth/login", data={
            "username": "dual_login_user",
            "password": "DualLoginSecure99!",
        }, follow_redirects=True)
        self.assertEqual(res_user.status_code, 200)
        self.assertIn(b"Two-Step Verification", res_user.data)
        mail_user = get_last_email()
        self.assertEqual(mail_user["to"], "dual_login@investigation.org")

        # 3b. Login via Email
        clear_test_outbox()
        with self.client.session_transaction() as sess:
            sess.clear()
        res_email = self.client.post("/auth/login", data={
            "username": "dual_login@investigation.org",
            "password": "DualLoginSecure99!",
        }, follow_redirects=True)
        self.assertEqual(res_email.status_code, 200)
        self.assertIn(b"Two-Step Verification", res_email.data)
        mail_email = get_last_email()
        self.assertEqual(mail_email["to"], "dual_login@investigation.org")

    # -------------------------------------------------------------------------
    # Test 4: Rejection of Suspended and Rejected Accounts
    # -------------------------------------------------------------------------
    def test_04_rejection_of_suspended_and_rejected_accounts(self):
        """Suspended and Rejected accounts are forbidden from logging in."""
        with self.app.app_context():
            # Suspended user
            suspended = User(
                username="suspended_officer",
                email="suspended@forensics.org",
                password_hash=generate_password_hash("SuspendedPass123!"),
                full_name="Suspended Officer",
                role=ROLE_FORENSIC_EXAMINER,
                is_active=False,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_SUSPENDED,
            )
            # Rejected user
            rejected = User(
                username="rejected_applicant",
                email="rejected@forensics.org",
                password_hash=generate_password_hash("RejectedPass123!"),
                full_name="Rejected Applicant",
                role=ROLE_READ_ONLY_REVIEWER,
                is_active=False,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_REJECTED,
            )
            db.session.add(suspended)
            db.session.add(rejected)
            db.session.commit()

        # Attempt login for suspended user
        res_susp = self.client.post("/auth/login", data={
            "username": "suspended_officer",
            "password": "SuspendedPass123!",
        }, follow_redirects=True)
        self.assertEqual(res_susp.status_code, 403)
        self.assertIn(b"suspended", res_susp.data)

        # Attempt login for rejected user
        res_rej = self.client.post("/auth/login", data={
            "username": "rejected_applicant",
            "password": "RejectedPass123!",
        }, follow_redirects=True)
        self.assertEqual(res_rej.status_code, 403)
        self.assertIn(b"rejected", res_rej.data)

    # -------------------------------------------------------------------------
    # Test 5: Admin User Management Operations (Approve, Reject, Suspend, Activate, Unlock)
    # -------------------------------------------------------------------------
    def test_05_admin_user_lifecycle_actions(self):
        """Administrator can approve, suspend, activate, reject, and unlock users."""
        with self.app.app_context():
            admin = User(
                username="admin_lifecycle_mgr",
                email="admin_lifecycle@forensics.org",
                password_hash=generate_password_hash("AdminPass123!"),
                full_name="Admin Lifecycle Manager",
                role=ROLE_ADMINISTRATOR,
                is_active=True,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_ACTIVE,
            )
            target = User(
                username="target_user_lifecycle",
                email="target_lifecycle@forensics.org",
                password_hash=generate_password_hash("TargetPass123!"),
                full_name="Target Lifecycle User",
                role=ROLE_LEAD_INVESTIGATOR,
                is_active=True,
                email_verified=True,
                pending_approval=True,
                status=ACCOUNT_STATUS_PENDING_VERIFICATION,
                failed_login_attempts=5,
                locked_until=datetime.utcnow() + timedelta(minutes=15),
            )
            db.session.add(admin)
            db.session.add(target)
            db.session.commit()
            admin_id = admin.id
            target_id = target.id

        # Authenticate as admin in session
        with self.client.session_transaction() as sess:
            sess["user_id"] = admin_id
            sess["user_role"] = ROLE_ADMINISTRATOR
            sess["authenticated_at"] = datetime.utcnow().isoformat()

        # 5a. Admin Approve
        res_appr = self.client.post(f"/auth/users/{target_id}/approve", follow_redirects=True)
        self.assertEqual(res_appr.status_code, 200)
        with self.app.app_context():
            t = db.session.get(User, target_id)
            self.assertFalse(t.pending_approval)
            self.assertEqual(t.status, ACCOUNT_STATUS_ACTIVE)
            self.assertTrue(t.is_active)

        # 5b. Admin Unlock
        res_unlock = self.client.post(f"/auth/users/{target_id}/unlock", follow_redirects=True)
        self.assertEqual(res_unlock.status_code, 200)
        with self.app.app_context():
            t = db.session.get(User, target_id)
            self.assertEqual(t.failed_login_attempts, 0)
            self.assertIsNone(t.locked_until)

        # 5c. Admin Suspend
        res_susp = self.client.post(f"/auth/users/{target_id}/suspend", follow_redirects=True)
        self.assertEqual(res_susp.status_code, 200)
        with self.app.app_context():
            t = db.session.get(User, target_id)
            self.assertEqual(t.status, ACCOUNT_STATUS_SUSPENDED)
            self.assertFalse(t.is_active)

        # 5d. Admin Activate
        res_act = self.client.post(f"/auth/users/{target_id}/activate", follow_redirects=True)
        self.assertEqual(res_act.status_code, 200)
        with self.app.app_context():
            t = db.session.get(User, target_id)
            self.assertEqual(t.status, ACCOUNT_STATUS_ACTIVE)
            self.assertTrue(t.is_active)

        # 5e. Admin Reject
        res_rej = self.client.post(f"/auth/users/{target_id}/reject", follow_redirects=True)
        self.assertEqual(res_rej.status_code, 200)
        with self.app.app_context():
            t = db.session.get(User, target_id)
            self.assertEqual(t.status, ACCOUNT_STATUS_REJECTED)
            self.assertFalse(t.is_active)

    # -------------------------------------------------------------------------
    # Test 6: Non-Admin Privilege Enforcement
    # -------------------------------------------------------------------------
    def test_06_non_admin_cannot_access_user_management(self):
        """Regular users cannot invoke administrative user actions."""
        with self.app.app_context():
            reviewer = User(
                username="reviewer_unpriv",
                email="reviewer_unpriv@forensics.org",
                password_hash=generate_password_hash("ReviewerPass123!"),
                full_name="Reviewer Unprivileged",
                role=ROLE_READ_ONLY_REVIEWER,
                is_active=True,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_ACTIVE,
            )
            victim = User(
                username="victim_account",
                email="victim@forensics.org",
                password_hash=generate_password_hash("VictimPass123!"),
                full_name="Victim Account",
                role=ROLE_FORENSIC_EXAMINER,
                is_active=True,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_ACTIVE,
            )
            db.session.add(reviewer)
            db.session.add(victim)
            db.session.commit()
            reviewer_id = reviewer.id
            victim_id = victim.id

        with self.client.session_transaction() as sess:
            sess["user_id"] = reviewer_id
            sess["user_role"] = ROLE_READ_ONLY_REVIEWER

        # Attempting user management index
        res_list = self.client.get("/auth/users")
        self.assertEqual(res_list.status_code, 403)

        # Attempting suspend
        res_susp = self.client.post(f"/auth/users/{victim_id}/suspend")
        self.assertEqual(res_susp.status_code, 403)

        # Victim should remain unchanged
        with self.app.app_context():
            v = db.session.get(User, victim_id)
            self.assertEqual(v.status, ACCOUNT_STATUS_ACTIVE)
            self.assertTrue(v.is_active)

    # -------------------------------------------------------------------------
    # Test 7: Help & User Guide Portal (/help)
    # -------------------------------------------------------------------------
    def test_07_help_guide_portal_access_and_content(self):
        """Users can access the in-app Help & User Guide both unauthenticated and authenticated."""
        with self.app.app_context():
            user = User(
                username="help_tester",
                email="help_tester@forensics.org",
                password_hash=generate_password_hash("HelpPass123!"),
                full_name="Help Tester",
                role=ROLE_READ_ONLY_REVIEWER,
                is_active=True,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_ACTIVE,
            )
            db.session.add(user)
            db.session.commit()
            user_id = user.id

        # Unauthenticated access succeeds (allows reviewing docs, registration guide, SMTP setup)
        res_unauth = self.client.get("/help")
        self.assertEqual(res_unauth.status_code, 200)
        html_unauth = res_unauth.data.decode("utf-8")
        self.assertIn("Investigator Operational Guide", html_unauth)

        # Authenticated access succeeds
        with self.client.session_transaction() as sess:
            sess["user_id"] = user_id
            sess["user_role"] = ROLE_READ_ONLY_REVIEWER

        res_auth = self.client.get("/help")
        self.assertEqual(res_auth.status_code, 200)
        html = res_auth.data.decode("utf-8")
        self.assertIn("Investigator Operational Guide", html)
        self.assertIn("How to Register an Account", html)
        self.assertIn("How Email OTP Verification Works", html)
        self.assertIn("How to Log In Using Password &amp; Two-Step OTP", html)
        self.assertIn("Uploading &amp; Preserving Digital Evidence", html)
        self.assertIn("Cryptographic Ledger Verification", html)
        self.assertIn("Exporting &amp; Digitally Signing Reports", html)
        self.assertIn("Secure Session Termination &amp; Logout", html)

    # -------------------------------------------------------------------------
    # Test 8: Template Validation: Zero Internal Development 'Phase' Strings
    # -------------------------------------------------------------------------
    def test_08_no_phase_development_labels_in_templates(self):
        """Scan all HTML templates to confirm removal of 'Phase 1' through 'Phase 7' strings."""
        template_dir = Path(__file__).resolve().parent.parent / "app" / "templates"
        self.assertTrue(template_dir.exists(), "Template directory must exist")

        phase_pattern = re.compile(r"Phase\s*[0-9]", re.IGNORECASE)
        violations = []

        for html_file in template_dir.rglob("*.html"):
            content = html_file.read_text(encoding="utf-8", errors="ignore")
            matches = phase_pattern.findall(content)
            if matches:
                violations.append(f"{html_file.name}: {matches}")

        self.assertEqual(violations, [], f"Found internal development Phase labels in templates: {violations}")

    # -------------------------------------------------------------------------
    # Test 9: Admin Recovery CLI Utility (manage_admin.py)
    # -------------------------------------------------------------------------
    def test_09_manage_admin_cli_tool(self):
        """CLI tool manage_admin.py lists admins and provisions new ones successfully."""
        script_path = Path(__file__).resolve().parent.parent / "manage_admin.py"
        self.assertTrue(script_path.exists(), "manage_admin.py must exist")

        env = os.environ.copy()
        env["DATABASE_URL"] = f"sqlite:///{self.test_db_path.as_posix()}"
        env["FLASK_ENV"] = "testing"

        # List admins
        result_list = subprocess.run(
            [sys.executable, str(script_path), "--list"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(result_list.returncode, 0)
        self.assertIn("Administrator Accounts", result_list.stdout)

        # Create new admin via CLI arguments
        result_create = subprocess.run(
            [
                sys.executable,
                str(script_path),
                "--username", "cli_admin_test",
                "--email", "cli_admin@forensics.org",
                "--password", "CliAdminSecretPassword123!",
                "--name", "CLI Admin Test",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(result_create.returncode, 0)
        self.assertIn("created successfully with email", result_create.stdout)

        # Verify new admin in database
        with self.app.app_context():
            cli_admin = User.query.filter_by(username="cli_admin_test").first()
            self.assertIsNotNone(cli_admin)
            self.assertEqual(cli_admin.email, "cli_admin@forensics.org")
            self.assertEqual(cli_admin.role, ROLE_ADMINISTRATOR)
            self.assertTrue(cli_admin.is_active)
            self.assertTrue(cli_admin.email_verified)
            self.assertFalse(cli_admin.pending_approval)
            self.assertEqual(cli_admin.status, ACCOUNT_STATUS_ACTIVE)


if __name__ == "__main__":
    unittest.main()
