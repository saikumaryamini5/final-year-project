# ForensicChain — Complete Authentication & Two-Step Email OTP Setup Guide
**Project:** Social Media & Messaging Application Forensic Analysis via Blockchain-Based Chain-of-Custody Verification for Corporate Insider-Threat Investigation  
**Version:** 7.1.0  
**Security Classification:** Enterprise Corporate Forensics & Incident Response Platform  

---

## 1. Overview & Architecture

ForensicChain Version 7.1.0 provides an enterprise-hardened **Zero-Trust Authentication Infrastructure** featuring:
1. **Public Investigator Registration:** Self-service registration portal with input sanitization, RFC email validation, NIST 800-63B password complexity enforcement, and restricted default role assignment (`Read-Only Reviewer`).
2. **Mandatory Registration Email Verification:** Cryptographic 6-digit One-Time Password (OTP) dispatched to registered email before account activation.
3. **Administrator Approval Gate:** Newly registered accounts enter `pending_approval = True` state and cannot access confidential investigation cases or intelligence dashboards until approved by an Administrator.
4. **Email OTP Two-Step Login Verification:** All user logins require credential verification followed by a single-use 6-digit OTP code dispatched to the investigator's verified email. Password verification alone grants zero access to protected application routes.
5. **Secure Self-Service Password Reset:** Time-limited (15-minute) SHA-256 hashed reset tokens with remote session invalidation.
6. **Robust Brute-Force & Enumeration Protections:** Sliding-window login rate limiting (10 requests/min), 5-attempt account lockout (15-minute freeze), uniform generic credential error messages, and OTP challenge attempt limits (5 max).

---

## 2. Authentication Workflows

### 2.1 Investigator Registration Workflow
```
[User] -> Submits Registration Form (Full Name, Username, Email, Password, Confirm)
   |
   v
[Server] -> Validates fields (RFC regex, unique checks, NIST 800-63B password policy)
   |
   v
[Server] -> Hashes password with salted PBKDF2/SHA-256
   |
   v
[Server] -> Provisions user with safe default role (Read-Only Reviewer)
            Sets email_verified=False, pending_approval=True
   |
   v
[Server] -> Generates 6-digit cryptographically secure OTP, salts & hashes (SHA-256)
   |
   v
[Email Service] -> Sends OTP code to registered email address
   |
   v
[User] -> Redirected to /auth/verify-email
```

### 2.2 Email Verification Workflow
```
[User] -> Enters 6-digit OTP on /auth/verify-email
   |
   v
[Server] -> Checks challenge expiration (< 300s), attempts (< 5), and single-use status
   |
   v
[Server] -> Constant-time verification (secrets.compare_digest) against stored salted hash
   |
   +--> Success: Marks challenge consumed, sets user.email_verified=True
   |             Redirects to /auth/login with administrative approval notice
   |
   +--> Failure: Increments attempt count, returns remaining attempts (locks at 5)
```

### 2.3 Two-Step Login Workflow
```
STEP 1: Credential Submission
[User] -> Submits Username/Email and Password to /auth/login
   |
   v
[Server] -> Sliding-window rate limiter check (max 10 attempts/60s)
   |
   v
[Server] -> Account lockout check (locked_until > UTC now)
   |
   v
[Server] -> Resolves user by username OR email (case-insensitive)
   |
   v
[Server] -> Validates password via PBKDF2/SHA-256 check_password()
   |        (Failure: increments failed_login_attempts, locks at 5, generic error)
   |
   v
[Server] -> Checks is_active == True, email_verified == True, pending_approval == False
   |
   v
STEP 2: Two-Step Challenge Generation
[Server] -> Invalidate prior unconsumed login OTP challenges for this user
[Server] -> Generates cryptographically random 6-digit OTP
[Server] -> Salts and hashes OTP (SHA-256), persists to otp_challenges table
[Server] -> Dispatches OTP email to user's registered address
[Server] -> Clears session, sets PENDING 2FA state (WITHOUT user_id!):
            session["pending_2fa_user_id"] = user.id
            session["pending_2fa_challenge_id"] = challenge.challenge_id
            session["pending_2fa_email_masked"] = mask_email(user.email)
            session["pending_2fa_expires_at"] = timestamp
   |
   v
[User] -> Redirected to /auth/verify-login-otp (Zero access to protected routes)
   |
   v
STEP 3: OTP Verification
[User] -> Enters 6-digit OTP on /auth/verify-login-otp
   |
   v
[Server] -> Verifies challenge expiration (< 300s), attempts (< 5), consumed_at is None
   |
   v
[Server] -> Constant-time hash comparison (secrets.compare_digest)
   |
   +--> Success: Marks challenge consumed, clears pending session,
   |             executes login_user(user) -> sets user_id, generates session_token
   |             Resets failed_login_attempts to 0, updates last_login
   |             Redirects to /dashboard (or /auth/change-password if flagged)
   |
   +--> Failure: Increments challenge.attempts, returns HTTP 400 with attempts left
```

### 2.4 Self-Service Password Reset Workflow
```
[User] -> Submits registered email to /auth/forgot-password
   |
   v
[Server] -> Generic confirmation displayed to prevent email enumeration
   |
   v (If account exists and active)
[Server] -> Generates 32-byte URL-safe reset token, hashes with SHA-256
[Server] -> Stores PasswordResetToken (valid for 15 minutes, single-use)
[Email Service] -> Sends reset link: /auth/reset-password/<token>
   |
   v
[User] -> Clicks link, enters new password and confirmation
   |
   v
[Server] -> Validates token validity (< 15 min, used_at is None)
[Server] -> Enforces NIST 800-63B password complexity policy
[Server] -> Updates user password_hash, clears temporary flag
[Server] -> Marks reset token consumed (used_at = UTC now)
[Server] -> Calls invalidate_user_sessions(user) -> revokes all active sessions
   |
   v
[User] -> Redirected to /auth/login to authenticate with new credentials
```

### 2.5 Administrator Approval Workflow
1. An administrator logs in and navigates to **Investigator Accounts** (`/auth/users`).
2. Pending registrations display a yellow **Pending** approval badge.
3. The administrator clicks the **Approve Registration** button (`<i class="bi bi-person-check-fill"></i>`).
4. Server verifies administrative permission (`manage_users`), sets `user.pending_approval = False`, records `approved_by` and `approved_at`, and logs audit event `USER_APPROVED`.
5. The investigator can now log in and complete two-step verification.

---

## 3. Environment Variables & SMTP Setup

Production deployments decouple email credentials from source code via `.env`.

### 3.1 Environment Configuration Template (`.env`)
```ini
# Flask Environment
FLASK_ENV=production
SECRET_KEY=change-to-a-cryptographically-random-32-byte-hex-string

# Database Connection (SQLite WAL mode)
DATABASE_URL=sqlite:///instance/forensics.db

# SMTP Email Delivery Configuration
MAIL_SERVER=smtp.office365.com
MAIL_PORT=587
MAIL_USE_TLS=true
MAIL_USERNAME=notifications@forensicchain.org
MAIL_PASSWORD=YourSecureSMTPAppPasswordHere
MAIL_DEFAULT_SENDER="ForensicChain Security Unit <no-reply@forensicchain.org>"

# OTP Challenge Security Settings
OTP_EXPIRY_SECONDS=300
MAIL_BACKEND=smtp

# Session & Security Settings
SESSION_COOKIE_SECURE=true
SESSION_COOKIE_HTTPONLY=true
SESSION_COOKIE_SAMESITE=Lax
WTF_CSRF_ENABLED=true
```

### 3.2 Supported SMTP Providers

| Provider | `MAIL_SERVER` | `MAIL_PORT` | `MAIL_USE_TLS` | Notes |
|---|---|:---:|:---:|---|
| **Office 365 / Exchange** | `smtp.office365.com` | `587` | `true` | Requires authenticated corporate sender address. |
| **Google Workspace / Gmail** | `smtp.gmail.com` | `587` | `true` | Requires 2FA + Google App Password. |
| **Amazon SES** | `email-smtp.us-east-1.amazonaws.com` | `587` | `true` | Requires verified domain in SES console. |
| **SendGrid / Twilio** | `smtp.sendgrid.net` | `587` | `true` | Username: `apikey`, Password: API Key. |
| **Mailgun** | `smtp.mailgun.org` | `587` | `true` | Standard SMTP credentials from domain settings. |
| **Internal Postfix / Relay** | `mail.internal.corp` | `25` or `587` | `true`/`false` | Whitelisted relay IP configuration. |

### 3.3 Test Mail Backend (Automated Testing)
For automated test suites and staging validation, set:
```ini
MAIL_BACKEND=testing
```
In this mode, outgoing emails are captured in `app.utils.email_service.TEST_OUTBOX` in memory. No network connections are initiated, enabling 100% deterministic, offline automated validation.

---

## 4. Database Schema & Migration Instructions

ForensicChain executes automated, backward-compatible migrations upon startup via `_run_migrations()` in `app/__init__.py`.

### 4.1 Schema Additions
1. **`users` Table:**
   - `email_verified BOOLEAN DEFAULT 1` (Pre-existing users migrated to `1`; new registrations initialized to `0`)
   - `pending_approval BOOLEAN DEFAULT 0` (Pre-existing users migrated to `0`; new registrations initialized to `1`)
   - `approved_by VARCHAR(100)`
   - `approved_at DATETIME`
2. **`otp_challenges` Table:**
   - `id INTEGER PRIMARY KEY`
   - `challenge_id VARCHAR(64) UNIQUE`
   - `user_id INTEGER FOREIGN KEY (users.id)`
   - `otp_hash VARCHAR(128)`
   - `salt VARCHAR(64)`
   - `purpose VARCHAR(32)` (`login`, `email_verification`, `password_reset`)
   - `created_at DATETIME`
   - `expires_at DATETIME`
   - `attempts INTEGER DEFAULT 0`
   - `max_attempts INTEGER DEFAULT 5`
   - `consumed_at DATETIME`
   - `ip_address VARCHAR(50)`
3. **`password_reset_tokens` Table:**
   - `id INTEGER PRIMARY KEY`
   - `token_hash VARCHAR(128) UNIQUE`
   - `user_id INTEGER FOREIGN KEY (users.id)`
   - `created_at DATETIME`
   - `expires_at DATETIME`
   - `used_at DATETIME`

### 4.2 Manual Migration Verification (SQLite CLI)
```bash
sqlite3 instance/forensics.db "PRAGMA table_info(users);"
sqlite3 instance/forensics.db "PRAGMA table_info(otp_challenges);"
sqlite3 instance/forensics.db "PRAGMA table_info(password_reset_tokens);"
```

---

## 5. Troubleshooting Email Delivery

| Symptom | Probable Cause | Diagnostic & Resolution |
|---|---|---|
| **`SMTP server is not configured`** | `MAIL_SERVER` missing in environment. | Ensure `MAIL_SERVER` is defined in `.env` or set `MAIL_BACKEND=testing`. |
| **`SMTPAuthenticationError`** | Invalid SMTP username or password. | Check app password; verify 2FA app passwords if using Google/Office365. |
| **`SMTPConnectError` / Timeout** | Firewall blocking port 587 or wrong server name. | Verify outbound connectivity to port 587: `Test-NetConnection smtp.example.com -Port 587`. |
| **Email received in Spam / Junk** | Missing SPF / DKIM / DMARC records on domain. | Configure SPF record `v=spf1 include:... ~all` for sender domain. |
| **OTP expired immediately** | Server system clock drift. | Synchronize host OS clock using NTP (`w32tm /resync` or `ntpdate`). |

---

## 6. Security Limitations & Non-Phishing-Resistant MFA Notice

> [!WARNING]
> **Email OTP Limitations:**  
> While email-based OTP provides a critical second factor that defends against password stuffing and credential reuse, it is **not phishing-resistant MFA** (such as FIDO2/WebAuthn hardware security keys).  
> If an attacker compromises an investigator's email account or executes an active adversary-in-the-middle (AiTM) reverse proxy, email OTP codes can be intercepted.  
> For maximum enterprise assurance, email accounts must be secured with hardware-backed MFA and conditional access policies.
