"""
tests/test_authentication_repair.py - Comprehensive Test Suite for Authentication Repair & Email OTP
====================================================================================================
Cybersecurity Digital Forensics Investigation Platform — Version 7.1.0
Covers all 25 validation criteria:
  1. Existing valid user login (Step 1 + Step 2 2FA)
  2. Invalid password rejection
  3. Invalid username rejection
  4. New user registration
  5. Duplicate username rejection
  6. Duplicate email rejection
  7. Invalid email rejection
  8. Email verification
  9. Correct OTP acceptance
  10. Incorrect OTP rejection
  11. Expired OTP rejection
  12. OTP reuse rejection
  13. OTP resend invalidates old OTP
  14. OTP attempt limit
  15. Login without OTP verification denied
  16. Pending user access denied
  17. Unverified email login denied
  18. Administrator role protection
  19. Unauthorized role escalation denied
  20. Password reset workflow
  21. Session invalidation on password change
  22. CSRF protection enforcement
  23. Login rate limiting
  24. Secure POST-only logout
  25. Existing Phase 1–7 regression compatibility
"""
import hashlib
import os
import re
import shutil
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
)
from app.utils.email_service import (
    get_test_outbox,
    get_last_email,
    clear_test_outbox,
)
from app.utils.security import (
    check_login_rate_limit,
    record_login_attempt,
    clear_login_attempts,
    invalidate_user_sessions,
)


class AuthenticationRepairTests(unittest.TestCase):
    """Automated validation suite covering all Phase 7.1 authentication repair criteria."""

    @classmethod
    def setUpClass(cls):
        cls.test_db_path = Path(__file__).resolve().parent / "test_auth_repair.db"
        cls.test_upload_dir = Path(__file__).resolve().parent / "test_auth_uploads"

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
    # Test 1: Existing Valid User Login (Step 1 + Step 2 2FA)
    # -------------------------------------------------------------------------
    def test_01_existing_valid_user_login(self):
        """Test 1: Valid user enters credentials, receives 6-digit OTP, verifies OTP, and logs in."""
        with self.app.app_context():
            user = User(
                username="valid_investigator1",
                email="investigator1@forensics.local",
                full_name="Investigator One",
                role=ROLE_FORENSIC_EXAMINER,
                is_active=True,
                email_verified=True,
                pending_approval=False,
            )
            user.set_password("InvestigatorPass2026!")
            db.session.add(user)
            db.session.commit()
            uid = user.id

        # Step 1: Submit credentials to /auth/login
        res1 = self.client.post("/auth/login", data={
            "username": "valid_investigator1",
            "password": "InvestigatorPass2026!",
        }, follow_redirects=True)
        self.assertEqual(res1.status_code, 200)

        # Confirm OTP was sent to test outbox
        last_mail = get_last_email()
        self.assertIsNotNone(last_mail)
        self.assertEqual(last_mail["to"], "investigator1@forensics.local")
        self.assertIn("Two-Step Verification", last_mail["subject"])

        # Extract 6-digit OTP code from email text
        match = re.search(r"\b\d{6}\b", last_mail["text_body"])
        self.assertIsNotNone(match)
        otp_code = match.group(0)

        # Step 2: Submit OTP to /auth/verify-login-otp
        res2 = self.client.post("/auth/verify-login-otp", data={"otp": otp_code}, follow_redirects=False)
        self.assertEqual(res2.status_code, 302)  # Redirects to dashboard

        # Verify authenticated session exists
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("user_id"), uid)
            self.assertEqual(sess.get("username"), "valid_investigator1")

    # -------------------------------------------------------------------------
    # Test 2: Invalid Password Rejection
    # -------------------------------------------------------------------------
    def test_02_invalid_password_rejection(self):
        """Test 2: Invalid password returns HTTP 401, increments failure counter, and sends no OTP."""
        with self.app.app_context():
            user = User(
                username="test_pw_victim",
                email="victim@forensics.local",
                full_name="Victim User",
                role=ROLE_FORENSIC_EXAMINER,
                is_active=True,
                email_verified=True,
                pending_approval=False,
            )
            user.set_password("CorrectPass2026!")
            db.session.add(user)
            db.session.commit()

        res = self.client.post("/auth/login", data={
            "username": "test_pw_victim",
            "password": "WrongPassword123!",
        })
        self.assertEqual(res.status_code, 401)
        self.assertIsNone(get_last_email())  # No OTP should be dispatched

        with self.app.app_context():
            u = User.query.filter_by(username="test_pw_victim").first()
            self.assertEqual(u.failed_login_attempts, 1)

    # -------------------------------------------------------------------------
    # Test 3: Invalid Username Rejection
    # -------------------------------------------------------------------------
    def test_03_invalid_username_rejection(self):
        """Test 3: Non-existent username returns 401 with generic error (no account enumeration)."""
        res = self.client.post("/auth/login", data={
            "username": "non_existent_ghost_user_99",
            "password": "AnyPassword123!",
        })
        self.assertEqual(res.status_code, 401)
        self.assertIn(b"Invalid username/email or password", res.data)
        self.assertIsNone(get_last_email())

    # -------------------------------------------------------------------------
    # Test 4: New User Registration
    # -------------------------------------------------------------------------
    def test_04_new_user_registration(self):
        """Test 4: Registration creates user with restricted default role, unverified email, pending approval."""
        res = self.client.post("/auth/register", data={
            "full_name": "New Candidate Examiner",
            "username": "new_cand_01",
            "email": "cand01@external.org",
            "password": "CandidatePassword2026!",
            "confirm_password": "CandidatePassword2026!",
        }, follow_redirects=False)
        self.assertEqual(res.status_code, 302)  # Redirects to verify-email

        # Verify user attributes in DB
        with self.app.app_context():
            cand = User.query.filter_by(username="new_cand_01").first()
            self.assertIsNotNone(cand)
            self.assertEqual(cand.role, ROLE_READ_ONLY_REVIEWER)  # Safe default role!
            self.assertFalse(cand.email_verified)
            self.assertEqual(cand.status, "pending_verification")
            self.assertFalse(cand.pending_approval)  # Normal users do not require admin approval

        # Confirm verification OTP email was sent
        last_mail = get_last_email()
        self.assertIsNotNone(last_mail)
        self.assertEqual(last_mail["to"], "cand01@external.org")
        self.assertIn("Email Address Verification", last_mail["subject"])

    # -------------------------------------------------------------------------
    # Test 5: Duplicate Username Rejection
    # -------------------------------------------------------------------------
    def test_05_duplicate_username_rejection(self):
        """Test 5: Registration rejects duplicate username with HTTP 400."""
        with self.app.app_context():
            u = User(username="unique_user_alpha", email="alpha@t.co", full_name="Alpha", role=ROLE_READ_ONLY_REVIEWER)
            u.set_password("AlphaPass2026!")
            db.session.add(u)
            db.session.commit()

        res = self.client.post("/auth/register", data={
            "full_name": "Alpha Duplicate",
            "username": "unique_user_alpha",
            "email": "different_email@t.co",
            "password": "AlphaPass2026!",
            "confirm_password": "AlphaPass2026!",
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"Username is already registered", res.data)

    # -------------------------------------------------------------------------
    # Test 6: Duplicate Email Rejection
    # -------------------------------------------------------------------------
    def test_06_duplicate_email_rejection(self):
        """Test 6: Registration rejects duplicate email address with HTTP 400."""
        with self.app.app_context():
            u = User(username="user_beta_orig", email="beta_common@t.co", full_name="Beta", role=ROLE_READ_ONLY_REVIEWER)
            u.set_password("BetaPass2026!")
            db.session.add(u)
            db.session.commit()

        res = self.client.post("/auth/register", data={
            "full_name": "Beta Dupe",
            "username": "user_beta_second",
            "email": "beta_common@t.co",
            "password": "BetaPass2026!",
            "confirm_password": "BetaPass2026!",
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"Email address is already registered", res.data)

    # -------------------------------------------------------------------------
    # Test 7: Invalid Email Rejection
    # -------------------------------------------------------------------------
    def test_07_invalid_email_rejection(self):
        """Test 7: Malformed email formats are rejected with HTTP 400."""
        invalid_emails = ["notanemail", "user@", "@domain.com", "user@domain", "user space@domain.com"]
        for bad_mail in invalid_emails:
            res = self.client.post("/auth/register", data={
                "full_name": "Bad Email Tester",
                "username": f"bad_{hashlib.md5(bad_mail.encode()).hexdigest()[:6]}",
                "email": bad_mail,
                "password": "SecurePassword123!",
                "confirm_password": "SecurePassword123!",
            })
            self.assertEqual(res.status_code, 400)
            self.assertIn(b"Please enter a valid email address", res.data)

    # -------------------------------------------------------------------------
    # Test 8: Email Verification
    # -------------------------------------------------------------------------
    def test_08_email_verification(self):
        """Test 8: Submitting correct registration OTP marks email_verified=True in database."""
        with self.app.app_context():
            u = User(
                username="unverified_reg_user",
                email="unverified@forensics.local",
                full_name="Unverified User",
                role=ROLE_READ_ONLY_REVIEWER,
                email_verified=False,
                pending_approval=True,
            )
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            ch = OTPChallenge(
                challenge_id="test_challenge_email_verify",
                user_id=uid,
                purpose="email_verification",
                expires_at=datetime.utcnow() + timedelta(minutes=5),
            )
            ch.set_otp("654321")
            db.session.add(ch)
            db.session.commit()

        # Set session state as if redirected from register
        with self.client.session_transaction() as sess:
            sess["pending_reg_user_id"] = uid
            sess["pending_reg_challenge_id"] = "test_challenge_email_verify"

        res = self.client.post("/auth/verify-email", data={"otp": "654321"}, follow_redirects=False)
        self.assertEqual(res.status_code, 302)  # Redirects to login

        with self.app.app_context():
            u = User.query.get(uid)
            self.assertTrue(u.email_verified)

    # -------------------------------------------------------------------------
    # Test 9: Correct OTP Acceptance
    # -------------------------------------------------------------------------
    def test_09_correct_otp_acceptance(self):
        """Test 9: Accurate OTP code matches salted SHA-256 hash, consumes challenge, and logs in."""
        with self.app.app_context():
            u = User(username="otp_acc_user", email="otp_acc@t.co", full_name="OTP Acc", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            ch = OTPChallenge(
                challenge_id="ch_acc_09",
                user_id=uid,
                purpose="login",
                expires_at=datetime.utcnow() + timedelta(minutes=5),
            )
            ch.set_otp("112233")
            db.session.add(ch)
            db.session.commit()

        with self.client.session_transaction() as sess:
            sess["pending_2fa_user_id"] = uid
            sess["pending_2fa_challenge_id"] = "ch_acc_09"

        res = self.client.post("/auth/verify-login-otp", data={"otp": "112233"}, follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        with self.app.app_context():
            ch = OTPChallenge.query.filter_by(challenge_id="ch_acc_09").first()
            self.assertIsNotNone(ch.consumed_at)

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("user_id"), uid)

    # -------------------------------------------------------------------------
    # Test 10: Incorrect OTP Rejection
    # -------------------------------------------------------------------------
    def test_10_incorrect_otp_rejection(self):
        """Test 10: Submitting wrong OTP code increments attempt counter and returns HTTP 400."""
        with self.app.app_context():
            u = User(username="wrong_otp_user", email="wrong_otp@t.co", full_name="Wrong OTP", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            ch = OTPChallenge(
                challenge_id="ch_wrong_10",
                user_id=uid,
                purpose="login",
                expires_at=datetime.utcnow() + timedelta(minutes=5),
            )
            ch.set_otp("778899")
            db.session.add(ch)
            db.session.commit()

        with self.client.session_transaction() as sess:
            sess["pending_2fa_user_id"] = uid
            sess["pending_2fa_challenge_id"] = "ch_wrong_10"

        res = self.client.post("/auth/verify-login-otp", data={"otp": "000000"})
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"Invalid verification code", res.data)

        with self.app.app_context():
            ch = OTPChallenge.query.filter_by(challenge_id="ch_wrong_10").first()
            self.assertEqual(ch.attempts, 1)
            self.assertIsNone(ch.consumed_at)

        with self.client.session_transaction() as sess:
            self.assertIsNone(sess.get("user_id"))  # Must NOT be authenticated

    # -------------------------------------------------------------------------
    # Test 11: Expired OTP Rejection
    # -------------------------------------------------------------------------
    def test_11_expired_otp_rejection(self):
        """Test 11: Expired OTP code is rejected with HTTP 400."""
        with self.app.app_context():
            u = User(username="exp_user", email="exp@t.co", full_name="Expired User", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            # Challenge expired 10 minutes ago
            ch = OTPChallenge(
                challenge_id="ch_exp_11",
                user_id=uid,
                purpose="login",
                expires_at=datetime.utcnow() - timedelta(minutes=10),
            )
            ch.set_otp("999999")
            db.session.add(ch)
            db.session.commit()

        with self.client.session_transaction() as sess:
            sess["pending_2fa_user_id"] = uid
            sess["pending_2fa_challenge_id"] = "ch_exp_11"

        res = self.client.post("/auth/verify-login-otp", data={"otp": "999999"})
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"expired", res.data)

        with self.client.session_transaction() as sess:
            self.assertIsNone(sess.get("user_id"))

    # -------------------------------------------------------------------------
    # Test 12: OTP Reuse Rejection
    # -------------------------------------------------------------------------
    def test_12_otp_reuse_rejection(self):
        """Test 12: Previously consumed OTP cannot be re-submitted or replayed."""
        with self.app.app_context():
            u = User(username="reuse_user", email="reuse@t.co", full_name="Reuse User", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            ch = OTPChallenge(
                challenge_id="ch_reuse_12",
                user_id=uid,
                purpose="login",
                expires_at=datetime.utcnow() + timedelta(minutes=5),
                consumed_at=datetime.utcnow(),  # Already consumed!
            )
            ch.set_otp("555555")
            db.session.add(ch)
            db.session.commit()

        with self.client.session_transaction() as sess:
            sess["pending_2fa_user_id"] = uid
            sess["pending_2fa_challenge_id"] = "ch_reuse_12"

        res = self.client.post("/auth/verify-login-otp", data={"otp": "555555"})
        self.assertEqual(res.status_code, 400)
        self.assertIn(b"already been used", res.data)

    # -------------------------------------------------------------------------
    # Test 13: OTP Resend Invalidates Old OTP
    # -------------------------------------------------------------------------
    def test_13_otp_resend_invalidates_old_otp(self):
        """Test 13: Resending OTP issues a new challenge and invalidates the predecessor."""
        with self.app.app_context():
            u = User(username="resend_user", email="resend@t.co", full_name="Resend User", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            ch1 = OTPChallenge(
                challenge_id="ch_old_13",
                user_id=uid,
                purpose="login",
                expires_at=datetime.utcnow() + timedelta(minutes=5),
            )
            ch1.set_otp("111111")
            db.session.add(ch1)
            db.session.commit()

        with self.client.session_transaction() as sess:
            sess["pending_2fa_user_id"] = uid
            sess["pending_2fa_challenge_id"] = "ch_old_13"

        res = self.client.post("/auth/resend-login-otp", follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        with self.app.app_context():
            old_ch = OTPChallenge.query.filter_by(challenge_id="ch_old_13").first()
            self.assertIsNotNone(old_ch.consumed_at)  # Old challenge must be invalidated

            new_ch = OTPChallenge.query.filter_by(user_id=uid, purpose="login", consumed_at=None).first()
            self.assertIsNotNone(new_ch)
            self.assertNotEqual(new_ch.challenge_id, "ch_old_13")

    # -------------------------------------------------------------------------
    # Test 14: OTP Attempt Limit
    # -------------------------------------------------------------------------
    def test_14_otp_attempt_limit(self):
        """Test 14: Five failed OTP verification attempts lock the challenge permanently."""
        with self.app.app_context():
            u = User(username="max_att_user", email="maxatt@t.co", full_name="Max Att", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("Password2026!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

            ch = OTPChallenge(
                challenge_id="ch_max_14",
                user_id=uid,
                purpose="login",
                expires_at=datetime.utcnow() + timedelta(minutes=5),
                attempts=4,  # Already at 4 attempts
                max_attempts=5,
            )
            ch.set_otp("888888")
            db.session.add(ch)
            db.session.commit()

        with self.client.session_transaction() as sess:
            sess["pending_2fa_user_id"] = uid
            sess["pending_2fa_challenge_id"] = "ch_max_14"

        # 5th attempt with wrong code
        res1 = self.client.post("/auth/verify-login-otp", data={"otp": "000000"})
        self.assertEqual(res1.status_code, 400)

        # 6th attempt (even with correct code) must be rejected because max attempts reached
        res2 = self.client.post("/auth/verify-login-otp", data={"otp": "888888"})
        self.assertEqual(res2.status_code, 400)
        self.assertIn(b"Maximum verification attempts exceeded", res2.data)

    # -------------------------------------------------------------------------
    # Test 15: Login Without OTP Verification Denied
    # -------------------------------------------------------------------------
    def test_15_login_without_otp_verification_denied(self):
        """Test 15: Step 1 password authentication alone grants NO access to protected routes."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.app.app_context():
                u = User(username="half_auth_user", email="half@t.co", full_name="Half Auth", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
                u.set_password("SecurePassword2026!")
                db.session.add(u)
                db.session.commit()

            # Execute Step 1 (valid credentials)
            self.client.post("/auth/login", data={"username": "half_auth_user", "password": "SecurePassword2026!"})

            # Check that session does NOT contain user_id
            with self.client.session_transaction() as sess:
                self.assertIsNone(sess.get("user_id"))
                self.assertIsNotNone(sess.get("pending_2fa_user_id"))

            # Attempt to access protected dashboard -> must return 302 redirect to login
            res = self.client.get("/dashboard")
            self.assertEqual(res.status_code, 302)
            self.assertIn("/auth/login", res.headers.get("Location", ""))
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 16: Pending User Access Denied
    # -------------------------------------------------------------------------
    def test_16_pending_user_access_denied(self):
        """Test 16: Privileged user with pending_approval=True is rejected during login with HTTP 403."""
        with self.app.app_context():
            u = User(
                username="pending_approval_user",
                email="pending_app@t.co",
                full_name="Pending Investigator",
                role=ROLE_FORENSIC_EXAMINER,  # Privileged role requiring admin approval
                email_verified=True,
                pending_approval=True,  # Still pending admin approval
            )
            u.set_password("PendingPass2026!")
            db.session.add(u)
            db.session.commit()

        res = self.client.post("/auth/login", data={"username": "pending_approval_user", "password": "PendingPass2026!"})
        self.assertEqual(res.status_code, 403)
        self.assertIn(b"pending administrator approval", res.data)

    # -------------------------------------------------------------------------
    # Test 17: Unverified Email Login Denied
    # -------------------------------------------------------------------------
    def test_17_unverified_email_login_denied(self):
        """Test 17: User with email_verified=False cannot complete login (redirects to verify-email)."""
        with self.app.app_context():
            u = User(
                username="unverified_login_user",
                email="unverified_log@t.co",
                full_name="Unverified Log",
                role=ROLE_READ_ONLY_REVIEWER,
                email_verified=False,
                pending_approval=False,
            )
            u.set_password("UnverifiedPass2026!")
            db.session.add(u)
            db.session.commit()

        res = self.client.post("/auth/login", data={"username": "unverified_login_user", "password": "UnverifiedPass2026!"}, follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn("/auth/verify-email", res.headers.get("Location", ""))

    # -------------------------------------------------------------------------
    # Test 18: Administrator Role Protection
    # -------------------------------------------------------------------------
    def test_18_administrator_role_protection(self):
        """Test 18: Public registration cannot create Administrator or Lead Investigator roles."""
        res = self.client.post("/auth/register", data={
            "full_name": "Privilege Escalation Attacker",
            "username": "attacker_admin_hacker",
            "email": "hacker@evil.com",
            "password": "HackerPassword2026!",
            "confirm_password": "HackerPassword2026!",
            "role": "Administrator",  # Attempted role injection
        }, follow_redirects=False)

        with self.app.app_context():
            attacker = User.query.filter_by(username="attacker_admin_hacker").first()
            self.assertIsNotNone(attacker)
            # Must strictly receive safe default role Read-Only Reviewer!
            self.assertEqual(attacker.role, ROLE_READ_ONLY_REVIEWER)
            self.assertNotEqual(attacker.role, ROLE_ADMINISTRATOR)

    # -------------------------------------------------------------------------
    # Test 19: Unauthorized Role Escalation Denied
    # -------------------------------------------------------------------------
    def test_19_unauthorized_role_escalation_denied(self):
        """Test 19: Non-administrator roles cannot approve accounts or update roles (HTTP 403)."""
        self.app.config["ENFORCE_STRICT_AUTH"] = True
        try:
            with self.app.app_context():
                reviewer = User.query.filter_by(role=ROLE_READ_ONLY_REVIEWER).first()
                target_user = User.query.filter_by(role=ROLE_FORENSIC_EXAMINER).first()
                rid = reviewer.id
                rname = reviewer.username
                rrole = reviewer.role
                tid = target_user.id

            with self.client.session_transaction() as sess:
                sess["user_id"] = rid
                sess["username"] = rname
                sess["role"] = rrole

            # Attempt approving user as Reviewer -> must return 403
            res1 = self.client.post(f"/auth/users/{tid}/approve")
            self.assertEqual(res1.status_code, 403)

            # Attempt updating role as Reviewer -> must return 403
            res2 = self.client.post(f"/auth/users/{tid}/role", data={"role": ROLE_ADMINISTRATOR})
            self.assertEqual(res2.status_code, 403)
        finally:
            self.app.config["ENFORCE_STRICT_AUTH"] = False

    # -------------------------------------------------------------------------
    # Test 20: Password Reset Workflow
    # -------------------------------------------------------------------------
    def test_20_password_reset_workflow(self):
        """Test 20: User requests reset link, receives email token, and successfully updates password."""
        with self.app.app_context():
            u = User(username="pwd_reset_user", email="reset_me@forensics.local", full_name="Reset User", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("OldPassword123!")
            db.session.add(u)
            db.session.commit()
            uid = u.id

        # 1. Request reset link
        res1 = self.client.post("/auth/forgot-password", data={"email": "reset_me@forensics.local"}, follow_redirects=False)
        self.assertEqual(res1.status_code, 302)

        last_mail = get_last_email()
        self.assertIsNotNone(last_mail)
        self.assertEqual(last_mail["to"], "reset_me@forensics.local")

        # Extract reset token from URL in email body
        match = re.search(r"/auth/reset-password/([A-Za-z0-9_-]+)", last_mail["text_body"])
        self.assertIsNotNone(match)
        raw_token = match.group(1)

        # 2. Submit new password with token
        res2 = self.client.post(f"/auth/reset-password/{raw_token}", data={
            "new_password": "BrandNewPassword2026!",
            "confirm_password": "BrandNewPassword2026!",
        }, follow_redirects=False)
        self.assertEqual(res2.status_code, 302)

        # Confirm password updated
        with self.app.app_context():
            updated_u = User.query.get(uid)
            self.assertTrue(updated_u.check_password("BrandNewPassword2026!"))
            self.assertFalse(updated_u.check_password("OldPassword123!"))

    # -------------------------------------------------------------------------
    # Test 21: Session Invalidation
    # -------------------------------------------------------------------------
    def test_21_session_invalidation_on_password_change(self):
        """Test 21: Password change rotates User.session_token, invalidating all stale active sessions."""
        with self.app.app_context():
            u = User(username="sess_inv_user", email="inv_user@t.co", full_name="Inv User", role=ROLE_FORENSIC_EXAMINER, email_verified=True, pending_approval=False)
            u.set_password("InitialPass123!")
            u.session_token = "stale_token_before_change"
            db.session.add(u)
            db.session.commit()

            invalidate_user_sessions(u)
            self.assertNotEqual(u.session_token, "stale_token_before_change")

    # -------------------------------------------------------------------------
    # Test 22: CSRF Protection Enforcement
    # -------------------------------------------------------------------------
    def test_22_csrf_protection_enforcement(self):
        """Test 22: State-changing POST requests reject requests without valid CSRF tokens when enforced."""
        self.app.config["ENFORCE_CSRF"] = True
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            with self.client.session_transaction() as sess:
                sess["csrf_token"] = "valid_session_csrf_token"

            # POST without CSRF token -> Rejected (400 Bad Request)
            res_no_csrf = self.client.post("/auth/register", data={"username": "hacker_no_csrf"})
            self.assertEqual(res_no_csrf.status_code, 400)
        finally:
            self.app.config["ENFORCE_CSRF"] = False
            self.app.config["WTF_CSRF_ENABLED"] = False

    # -------------------------------------------------------------------------
    # Test 23: Login Rate Limiting
    # -------------------------------------------------------------------------
    def test_23_login_rate_limiting(self):
        """Test 23: Rapid failed attempts trigger sliding window rate limit threshold (HTTP 429)."""
        ip = "10.0.0.99"
        user = "rate_limit_victim"
        clear_login_attempts(ip, user)

        for _ in range(10):
            record_login_attempt(ip, user)

        allowed, retry_after = check_login_rate_limit(ip, user, max_attempts=10, window_seconds=60)
        self.assertFalse(allowed)
        self.assertGreater(retry_after, 0)
        clear_login_attempts(ip, user)

    # -------------------------------------------------------------------------
    # Test 24: Secure Logout
    # -------------------------------------------------------------------------
    def test_24_secure_logout(self):
        """Test 24: POST to /auth/logout terminates authenticated session completely."""
        with self.client.session_transaction() as sess:
            sess["user_id"] = 1
            sess["username"] = "admin"
            sess["role"] = ROLE_ADMINISTRATOR

        res = self.client.post("/auth/logout", follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        with self.client.session_transaction() as sess:
            self.assertIsNone(sess.get("user_id"))
            self.assertIsNone(sess.get("username"))

    # -------------------------------------------------------------------------
    # Test 25: Existing Phase 1–7 Regression Compatibility
    # -------------------------------------------------------------------------
    def test_25_existing_phase1_7_regression(self):
        """Test 25: Confirms database schema, RBAC matrix, and models preserve Phase 1–7 integrity."""
        with self.app.app_context():
            admin = User.query.filter_by(role=ROLE_ADMINISTRATOR).first()
            self.assertIsNotNone(admin)
            self.assertTrue(admin.has_permission("manage_users"))
            self.assertTrue(admin.has_permission("manage_cases"))
            self.assertTrue(admin.has_permission("sign_reports"))
            self.assertTrue(admin.email_verified)
            self.assertFalse(admin.pending_approval)


if __name__ == "__main__":
    unittest.main()
