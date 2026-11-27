# ForensicChain — Digital Forensics Investigation Platform

> **Social Media & Messaging Application Forensic Analysis via Blockchain-Based Chain-of-Custody Verification for Corporate Insider-Threat Investigation**

---

> 🛡️ **ForensicChain Version 7.1.0 — Enterprise Production Release**  
> ForensicChain is an enterprise-grade digital forensics platform implementing an end-to-end zero-trust architecture, multi-factor email OTP two-step verification, self-service registration and email verification, sliding-window rate limiting, account lockout recovery, automated SHA-256 cryptographic chain-of-custody tracking, tamper-evident audit ledger with backward-hash chaining, 2048-bit RSA PKCS#1 v1.5 report signing with trusted key rotation and revocation registries, messaging artifact extraction (WhatsApp, Telegram, EML, CSV), behavioral insider-threat scoring (0–100), interactive Vis.js relationship graphs, data exfiltration pathway reconstruction, disaster recovery path traversal defense, and court-ready 15-section forensic reliability PDF reports adhering to ISO/IEC 27037 standards.  
>  
> *Evidentiary Notice:* All cryptographic verifications confirm internal algorithmic consistency and chain-of-custody integrity within the software environment; they do not independently attest to pre-ingest authenticity or guarantee judicial admissibility. Raw evidence files are preserved byte-for-byte under filesystem read-only locks, with analytical tasks staged strictly in isolated ephemeral working copies.

---

## Architecture & Enterprise Modules

| Enterprise Module | Capabilities & Features | Verification Status |
|---|---|:---:|
| **Identity & Zero-Trust Access** | Multi-factor email OTP verification, sliding-window rate limiting, 5-attempt account lockout, session token rotation, and POST-only CSRF-protected logout. | ✅ Fully Operational |
| **Self-Service Registration & Onboarding** | Self-service registration with automated 6-digit cryptographic OTP delivery, email verification, and automatic account activation into the default `Read-Only Reviewer` role without administrator bottlenecks. | ✅ Fully Operational |
| **Multi-Recipient Email Dispatcher** | Independent envelope routing for individual users, supporting Gmail SMTP (port 587 STARTTLS) with sanitized envelope headers, automatic whitespace removal from Google App Passwords, and console fallback for offline environments. | ✅ Fully Operational |
| **Account Lifecycle & Admin Panel** | Five-state lifecycle management (`pending_verification`, `active`, `suspended`, `rejected`), real-time status badges, role elevation approval, instant account suspension/activation, and password reset orchestration. | ✅ Fully Operational |
| **Admin Recovery CLI (`manage_admin.py`)** | Dedicated administrative CLI utility to list registered administrators, provision new admin accounts, or reset credentials offline without direct SQL manipulation. | ✅ Fully Operational |
| **Overview Dashboard & Navigation** | Real-time statistics, active investigation trackers, evidence integrity status, recent chain-of-custody transactions, quick-action shortcuts, and in-app Help guide. | ✅ Fully Operational |
| **Evidence Ingestion & Sandboxing** | Whitelisted upload validation (files never executed), UUID naming, SHA-256 baseline hashing, filesystem read-only locks (`chmod 0o444`), and ephemeral working copies. | ✅ Fully Operational |
| **Cryptographic Blockchain Ledger** | Sequential SHA-256 block hashing, Genesis Block #0, backward hash link integrity verification, tamper detection engine, and cryptographic block detail inspection. | ✅ Fully Operational |
| **Forensic Re-Verification & Diff Engine** | Live disk re-hashing vs. stored baseline with unambiguous PASS/FAIL status, differential byte/size/hash file comparisons, and RFC 4180 CSV / schema-validated JSON audit exports. | ✅ Fully Operational |
| **Messaging Artifact Extraction** | Multi-platform forensic parser for WhatsApp exports (.txt), Telegram message dumps (.json), RFC 822 EML emails (.eml), and corporate communication logs (.csv). | ✅ Fully Operational |
| **Insider Threat Detection & Risk Scoring** | Heuristic threat rules (intellectual property keywords, off-hours activity, unauthorized egress channels), weighted 0–100 behavioral threat scoring, and cross-platform indicator correlation. | ✅ Fully Operational |
| **Interactive Relationship Graph** | Vis.js network visualization mapping employees, files, external contacts, communication channels, investigation cases, and blockchain ledger seals. | ✅ Fully Operational |
| **Data Exfiltration Pathway Reconstruction** | 4-stage exfiltration pipeline (Staging, Transmission, Cloud Storage, Egress) with verified timeline milestones, evidence linkages, and forensic gap indicators. | ✅ Fully Operational |
| **Multi-Case Intelligence & Global Timeline** | Cross-case entity correlation (shared attachments, common external contacts, exfiltration endpoints), and unified chronological timeline filtering across cases and platforms. | ✅ Fully Operational |
| **Digital Report Signing (RSA-2048)** | PKCS#1 v1.5 SHA-256 digital signature generation, trusted public-key lifecycle management (`trusted_keys.json`), key rotation, revocation registries, and 6-stage verification engine. | ✅ Fully Operational |
| **Tamper-Evident Audit Logging** | Sequential SHA-256 backward hash chain computed over canonical JSON log records; detects record insertion, modification, and deletion. | ✅ Fully Operational |
| **Disaster Recovery & Backup Engine** | Cryptographic backup manifests, path-traversal (zip-slip) defense, SQLite integrity verification pragmas, and atomic restore staging. | ✅ Fully Operational |
| **Court-Ready PDF Reports** | 16-section comprehensive investigation reports and 15-section forensic reliability audit reports formatted with ReportLab adhering to ISO/IEC 27037 standards. | ✅ Fully Operational |
| **In-Application Help & User Guide** | Dedicated in-app documentation portal at `/help` detailing authentication workflows, evidence handling, blockchain verification, threat scoring, and operational best practices. | ✅ Fully Operational |

---

## System Directory Structure

```
forensics_app/
├── run.py                               # Application entry point with safe database initialization
├── config.py                            # Production & development configuration with absolute path resolution
├── wsgi.py                              # WSGI application wrapper for production servers (Gunicorn/Waitress)
├── manage_admin.py                      # CLI tool for administrator provisioning and password recovery
├── requirements.txt                     # Core dependencies (Flask, SQLAlchemy, ReportLab, cryptography)
├── README.md                            # Comprehensive system documentation
├── SECURITY.md                          # Security policy, threat model & RBAC matrix
├── DEPLOYMENT.md                        # Production deployment and operations guide
├── AUTHENTICATION_SETUP.md              # Authentication, zero-trust lifecycle & SMTP setup guide
├── instance/
│   ├── forensics.db                     # SQLite database (WAL mode, foreign keys enabled)
│   └── keys/
│       ├── report_signing_key.pem       # RSA 2048-bit private key (restricted permissions)
│       ├── report_verifying_key.pem     # RSA 2048-bit public key
│       └── trusted_keys.json            # Public key trust registry (active, rotated, revoked keys)
├── app/
│   ├── __init__.py                      # Application factory, automatic migrations & admin seeding
│   ├── blockchain/
│   │   ├── ledger.py                    # LedgerBlock model & CryptoLedger verification engine
│   │   └── __init__.py
│   ├── forensics/                       # Forensic & Threat Intelligence Engines
│   │   ├── artifact_extractor.py        # WhatsApp, Telegram, EML, CSV parser & UTC normalizer
│   │   ├── insider_threat.py            # Behavioral detection rules & 0-100 risk scoring
│   │   ├── correlation.py               # Cross-platform evidence correlator
│   │   ├── ai_assistant.py              # Explainable rule-based synthesis & gap identification
│   │   ├── graph_builder.py             # Vis.js relationship graph builder & node/edge validator
│   │   ├── exfiltration.py              # Data exfiltration pathway reconstructor & gap analyzer
│   │   ├── behavioral_analytics.py      # Statistical profiling & baseline analytics engine
│   │   ├── multi_case_correlation.py    # Cross-case shared indicator correlator
│   │   ├── report_generator.py          # 16-section investigation & 15-section reliability PDF generator
│   │   ├── report_signer.py             # RSA PKCS#1 v1.5 signer, key lifecycle & 6-stage verifier
│   │   └── __init__.py
│   ├── models/
│   │   ├── user.py                      # User, OTPChallenge, PasswordResetToken, AuditLog models
│   │   ├── evidence.py                  # Evidence & EvidenceVerificationLog models
│   │   ├── custody.py                   # CustodyEvent model
│   │   ├── investigation.py             # Investigation, CaseAssignment, Note, Finding, Task models
│   │   └── __init__.py
│   ├── routes/
│   │   ├── main.py                      # Dashboard, global timeline, in-app help guide (/help)
│   │   ├── auth.py                      # Login, OTP verification, register, password reset, user management
│   │   ├── admin.py                     # Security dashboard, audit hash verification, backups
│   │   ├── evidence.py                  # Evidence upload, advanced verification, comparison, PDF
│   │   ├── blockchain.py                # Ledger dashboard, custody verification, API, exports
│   │   ├── custody.py                   # Chain of custody views
│   │   ├── investigation.py             # Threat dashboard, graph, pathways, multi-case, timeline, PDF
│   │   ├── analysis.py                  # Forensic analysis overview
│   │   ├── reports.py                   # System audit exports & report verifier
│   │   ├── settings.py                  # Application configuration & system modules
│   │   └── __init__.py
│   ├── utils/
│   │   ├── security.py                  # RBAC decorators, rate limiter, password validator, session invalidator
│   │   ├── audit.py                     # Backward-hash chained audit logger & verification engine
│   │   ├── email_service.py             # Multi-recipient SMTP dispatcher, App Password sanitizer, test outbox
│   │   ├── backup.py                    # Disaster recovery, path traversal defense, integrity pragma
│   │   ├── file_utils.py                # Safe file upload, SHA-256 hashing utilities
│   │   ├── forensics.py                 # Multi-attribute verification, read-only locking, working copies
│   │   └── __init__.py
│   ├── templates/                       # Contextual auto-escaping HTML5 templates (clean UI, no dev tags)
│   ├── static/                          # Dark cybersecurity UI styles, charts, and client scripts
│   └── uploads/                         # Master evidence repository & working copies
└── tests/
    ├── test_phase1_validation.py        # Foundation & baseline routing tests
    ├── test_phase2_validation.py        # Cryptographic ledger tests
    ├── test_phase3_validation.py        # Evidence verification & differential tests
    ├── test_phase4_validation.py        # Artifact extraction & threat scoring tests
    ├── test_phase5_validation.py        # Relationship graph & exfiltration tests
    ├── test_phase6_validation.py        # RBAC, collaboration & backup tests
    ├── test_phase7_validation.py        # Security audit & zero-trust tests
    ├── test_authentication_repair.py    # Authentication repair & OTP tests
    ├── test_database_path_fix.py        # SQLite path resolution & connectivity tests
    └── test_final_stabilization.py      # Final stabilization, multi-recipient, lifecycle & UI tests
```

---

## Installation & Setup

### 1. Prerequisites
- **Python**: 3.10 or higher (tested on Python 3.14 on Windows and Linux)
- **Database**: SQLite3 (bundled with Python; uses WAL mode and foreign key constraints)
- **Browser**: Modern web browser (Google Chrome, Microsoft Edge, Mozilla Firefox)

### 2. Environment Setup
Clone or place the project folder in your desired workspace:
```powershell
cd d:\project\forensics_app
```

Create and activate a Python virtual environment:
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

Install the required dependencies:
```powershell
pip install -r requirements.txt
```

### 3. Environment Configuration (`.env`)
Create a `.env` file in `d:\project\forensics_app` (or configure your deployment environment variables). A reference template is provided in `.env.example`:

```env
# Flask Core
FLASK_APP=run.py
FLASK_ENV=production
SECRET_KEY=generate-a-strong-random-hex-string-at-least-32-bytes

# Database Configuration (Resolved absolutely to instance/forensics.db)
DATABASE_URL=sqlite:///d:/project/forensics_app/instance/forensics.db

# Email / Gmail SMTP Configuration
MAIL_BACKEND=smtp
MAIL_SERVER=smtp.gmail.com
MAIL_PORT=587
MAIL_USE_TLS=True
MAIL_USERNAME=your-account@gmail.com
MAIL_PASSWORD=your-16-character-google-app-password
MAIL_DEFAULT_SENDER="ForensicChain Security" <your-account@gmail.com>

# Rate Limiting & Account Security
RATE_LIMIT_LOGIN=5/minute
MAX_LOGIN_ATTEMPTS=5
ACCOUNT_LOCKOUT_MINUTES=15
OTP_EXPIRY_MINUTES=5

# Initial Administrator Seed (Used on first database creation)
INITIAL_ADMIN_USERNAME=admin
INITIAL_ADMIN_PASSWORD=YourSecureAdminPassword123!
```

---

## Email OTP Setup with Gmail SMTP

ForensicChain uses multi-recipient email delivery for two-step login verification, registration challenges, and password resets. Each user receives their verification email at their own unique registered email address.

### Setting Up a Google App Password
1. Sign in to your Google Account at [https://myaccount.google.com/](https://myaccount.google.com/).
2. Navigate to **Security** > **How you sign in to Google**.
3. Ensure **2-Step Verification** is turned **ON**.
4. In the search bar at the top or under 2-Step Verification, search for **App passwords**.
5. Under "App name", enter `ForensicChain` and click **Create**.
6. Google will generate a 16-character App Password (e.g., `abcd efgh ijkl mnop`).
7. Copy this password and paste it into `MAIL_PASSWORD` in your `.env` file:
   ```env
   MAIL_PASSWORD=abcd efgh ijkl mnop
   ```
   *(Note: ForensicChain automatically strips whitespace from the password before authenticating with Gmail SMTP).*
8. Set `MAIL_USERNAME` to your full Gmail address (e.g., `your-account@gmail.com`).
9. Set `MAIL_BACKEND=smtp`.

### Offline / Development Mode
If you are working offline or testing without an active internet connection, you can set:
```env
MAIL_BACKEND=console
```
All generated OTPs will be displayed directly in the terminal application logs.

---

## User Workflows & Account Lifecycle

ForensicChain enforces an explicit account lifecycle that keeps email verification separate from privileged administrator approval:

```
[ New Registration ]
        │
        ▼
   ( State: Email Pending ) ──[ Send 6-digit OTP ]──► User's Email
        │
        ▼
   [ Enter OTP at /auth/verify-email ]
        │
        ▼
   ( State: Active ) ◄── Automatically Activated!
        │                 (Default Role: Read-Only Reviewer)
        │
        ├──► User logs in immediately with Username/Email + Password + Login OTP
        │
        └──► If user needs privileged roles (Examiner, Lead Investigator, Auditor, Admin):
                 │
                 ▼
             Admin reviews in Admin Panel (`/auth/users`) ──► Elevates Role
```

### 1. Normal User Workflow
1. **Registration:**
   - Navigate to `/auth/register`.
   - Provide Full Name, Username, Email address, and Password.
   - The system registers the account in `pending_verification` state with default role `Read-Only Reviewer` and immediately emails a secure 6-digit OTP to that exact address.
2. **Email Verification:**
   - The user is redirected to `/auth/verify-email`.
   - Enter the 6-digit OTP received in the email.
   - Upon verification, the user's status transitions directly to **Active** (`is_active = True`, `email_verified = True`, `pending_approval = False`).
   - The user is redirected to the login page with a success confirmation. **No admin approval is required for standard access.**
3. **Login:**
   - Navigate to `/auth/login`.
   - Enter Username or Email address, along with Password.
   - An email OTP challenge is dispatched to the user's registered address.
   - Enter the OTP at `/auth/verify-login-otp` to receive an authenticated session.
4. **Access:**
   - The user is taken directly to the **Overview Dashboard** (`/dashboard`), where they can view cases, browse evidence timelines, inspect the cryptographic ledger, and access the comprehensive **Help & User Guide** at `/help`.

### 2. Administrator Workflow & Account Governance
Administrators have access to the User Management console at `/auth/users`:
- **Role Elevation:** When a user requires write access (Forensic Examiner, Lead Investigator) or auditing privileges, an Administrator can change their role and click **Approve Role**.
- **Account Suspension:** Click **Suspend** to immediately deactivate an account and terminate any active sessions.
- **Account Activation:** Click **Activate** to reinstate a suspended account.
- **Account Rejection:** Click **Reject** to deny an unauthorized account.
- **Account Unlock:** If an investigator triggers account lockout through 5 failed password attempts, an Administrator can click **Unlock** to reset the failed counter immediately.
- **Password Reset:** Administrators can dispatch password reset links directly from the interface.

### 3. Administrator CLI Recovery Tool (`manage_admin.py`)
If access to the web interface is unavailable or you need to provision or inspect administrator accounts offline, use `manage_admin.py`:

```powershell
# List all registered administrator accounts
python manage_admin.py --list

# Provision or update an administrator with interactive prompts
python manage_admin.py

# Provision or update an administrator via command-line arguments
python manage_admin.py --username admin --email admin@example.com --password "YourSuperSecurePassword123!"
```

---

## Launching the Application

### 1. Run the Development Server
```powershell
python run.py
```
- Access the web interface at **`http://127.0.0.1:5000`**.
- Check system health at **`http://127.0.0.1:5000/health`**.
- Access the in-app User Guide at **`http://127.0.0.1:5000/help`**.

### 2. Production Server Execution (WSGI)
For production environments, launch with Waitress (Windows) or Gunicorn (Linux):
```powershell
# Windows
waitress-serve --listen=127.0.0.1:5000 wsgi:application

# Linux
gunicorn --workers 4 --bind 127.0.0.1:5000 wsgi:application
```

---

## Automated Validation & Regression Test Suite

ForensicChain maintains an extensive suite of automated validation tests. All tests run against isolated, temporary SQLite test databases and directories, completely preserving production database records.

Execute individual test suites:

```powershell
# 1. Foundation & Routing Tests
python -m unittest tests.test_phase1_validation

# 2. Cryptographic Blockchain Ledger Tests
python run_validation_report.py

# 3. Evidence Verification & Differential Comparison Tests
python run_phase3_validation_report.py

# 4. Artifact Extraction & Threat Scoring Tests
python run_phase4_validation_report.py

# 5. Relationship Graph & Exfiltration Reconstruction Tests
python run_phase5_validation_report.py

# 6. Collaboration, RBAC & Backup Tests
python run_phase6_validation_report.py

# 7. Security Audit & Zero-Trust Architecture Tests
python run_phase7_validation_report.py

# 8. Authentication Repair & Email OTP Tests
python run_auth_validation_report.py

# 9. SQLite Database Path Resolution Tests
python -m unittest tests.test_database_path_fix

# 10. Final Stabilization & Account Lifecycle Tests
python -m unittest tests.test_final_stabilization
```

Execute the full regression suite across all modules:
```powershell
python -m unittest discover -s tests -p "test_*.py"
```

---

## Troubleshooting Guide

| Issue / Symptom | Root Cause | Solution |
|---|---|---|
| `OperationalError: unable to open database file` | Relative path resolution failure or missing `instance/` folder. | ForensicChain automatically resolves paths via `_resolve_db_uri()` in `config.py` and creates the `instance/` directory on startup. Ensure write permissions exist on the project folder. |
| `SMTPAuthenticationError (535 5.7.8)` | Incorrect Gmail password or using primary account password instead of App Password. | Ensure 2-Step Verification is enabled on your Google Account and generate an App Password at `myaccount.google.com/apppasswords`. Enter the 16-character key in `MAIL_PASSWORD`. |
| OTP emails not arriving | Gmail rate limit, spam filter, or network firewall blocking port 587. | Check the spam/junk folder. Test with `MAIL_BACKEND=console` to verify OTP generation in terminal logs. Check firewall outbound access for TCP port 587. |
| User cannot log in after registration | Account awaiting email OTP verification. | User must enter the 6-digit OTP at `/auth/verify-email`. Once verified, the account is immediately active without administrator approval. |
| Account locked out message | 5 consecutive failed login attempts within 15 minutes. | Wait 15 minutes for sliding window expiry, or have an administrator unlock the account in the Admin Panel (`/auth/users`), or run `manage_admin.py`. |
| "Session expired or invalid" | Session inactivity timeout or CSRF token mismatch. | Return to `/auth/login`, ensure cookies are enabled, and log in again. Ensure state-changing requests use `POST` with CSRF tokens. |

---

## Legal & Evidentiary Notice

> [!IMPORTANT]
> **Internal Cryptographic Consistency vs. Judicial Admissibility:**  
> The cryptographic mechanisms implemented within ForensicChain (including SHA-256 digests, backward-hash audit chains, RSA-2048 PKCS#1 v1.5 digital signatures, and blockchain custody blocks) mathematically verify that data stored within the platform has not been modified since ingest.  
>  
> Cryptographic verification **does NOT** independently prove that raw evidence originated from an authentic third-party source prior to acquisition, nor does it guarantee legal admissibility in any court of law. Admissibility requires strict adherence to physical chain-of-custody protocols, acquisition under ISO/IEC 27037 standards, qualified expert testimony, and judicial evaluation under applicable evidentiary statutes (e.g., US Federal Rules of Evidence 901/902, UK Police and Criminal Evidence Act 1984 s.69).
