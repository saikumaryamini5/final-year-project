# ForensicChain Deployment & Operations Guide
**Version:** 7.1.0 (Phase 7.1 — Complete Authentication Repair & Email OTP Two-Step Verification)  
**Classification:** Enterprise Forensic Intelligence & Cryptographic Evidence Platform

---

## 1. Overview
ForensicChain Version 7.0.0 implements an enterprise Zero-Trust security model, removal of all default credentials, cryptographic backward-hash audit logging, multi-attribute evidence preservation with filesystem read-only attributes, 6-stage RSA report signature verification with trusted key registry management (rotation and revocation), and disaster recovery validation with path traversal defenses.

---

## 2. System Requirements
- **Python:** 3.10+ (Tested on Python 3.14)
- **Database:** SQLite 3.35+ (with Write-Ahead Logging & Foreign Keys enabled) or PostgreSQL 14+
- **OS:** Linux (Ubuntu 22.04 LTS / RHEL 9), Windows Server 2022 / Windows 11
- **Memory:** Minimum 4 GB RAM recommended (8 GB+ for concurrent multi-case graph analytics)
- **Storage:** Dedicated write-once/read-only evidence volume with SHA-256 integrity monitoring

---

## 3. Zero-Trust Configuration & Secret Management
Production deployments must strictly decouple secrets and configuration from application source code.

### 3.1 Initial Administrator Provisioning (No Default Passwords)
ForensicChain Version 7.0.0 completely eliminates hardcoded factory passwords. Upon initial startup or database initialization, initial administrative credentials must be provisioned via environment variables:

```bash
# Provision Initial Administrator
export INITIAL_ADMIN_USERNAME="sec_admin"
export INITIAL_ADMIN_PASSWORD="MySecureAdminPassword123!"
```

Upon first login, the platform detects `must_change_password=True` and redirects the administrator to `/change-password` before granting access to any sensitive case or evidence views.

### 3.2 Environment Configuration
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Generate an unpredictable, cryptographically random secret key:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```
Configure `.env`:
```ini
FLASK_APP=run.py
FLASK_ENV=production
SECRET_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
DATABASE_URL=sqlite:///instance/forensics.db
INITIAL_ADMIN_USERNAME=sec_admin
INITIAL_ADMIN_PASSWORD=MySecureAdminPassword123!
UPLOAD_FOLDER=uploads
BACKUP_FOLDER=backups
KEYS_FOLDER=instance/keys
SESSION_COOKIE_SECURE=True
SESSION_COOKIE_HTTPONLY=True
SESSION_COOKIE_SAMESITE=Lax
PERMANENT_SESSION_LIFETIME=1800
ENFORCE_STRICT_AUTH=True

# Email & SMTP Two-Step Verification (Phase 7.1)
MAIL_SERVER=smtp.example.com
MAIL_PORT=587
MAIL_USE_TLS=True
MAIL_USE_SSL=False
MAIL_USERNAME=notifications@forensicchain.local
MAIL_PASSWORD=ProductionSmtpAppSecretPassword!
MAIL_DEFAULT_SENDER=ForensicChain Security <no-reply@forensicchain.local>
OTP_EXPIRY_SECONDS=300
MAIL_BACKEND=smtp
```

### 3.3 Email Delivery & OTP Multi-Factor Verification
ForensicChain Version 7.1.0 requires email delivery for two-step login verification, new investigator registration confirmation, and secure password reset workflows.

- **Production Mode (`MAIL_BACKEND=smtp`):** Configures direct TLS/SSL communication with corporate mail relays or cloud transactional email services (AWS SES, SendGrid, Office 365, Postmark).
- **Testing & Isolated Lab Mode (`MAIL_BACKEND=test`):** Captures all generated OTPs and password reset tokens in an in-memory test queue (`TEST_OUTBOX`), ensuring automated unit and integration tests run offline without external network dependencies.
- **Development Fallback Mode (`MAIL_BACKEND=console`):** Prints outbound notification details and OTP challenge codes directly to system logs for local debugging.

> [!NOTE]
> All OTP codes are single-use 6-digit integers stored exclusively as salted SHA-256 digests (`OTPChallenge` model). Raw OTP values expire after 300 seconds (5 minutes) and are locked out after 5 consecutive failed verification attempts.

---

## 4. Cryptographic Key Management & RSA Lifecycle

### 4.1 Key Storage & Permissions
Digital signature keys reside in `instance/keys/` and must never be committed to version control.
- `instance/keys/report_signing_key.pem` (Private key, permissions `0o600`)
- `instance/keys/report_verifying_key.pem` (Public verification key)
- `instance/keys/trusted_keys.json` (Registry tracking active, rotated, and revoked key IDs with SHA-256 fingerprints)

On Linux/macOS, enforce permissions:
```bash
chmod 700 instance/keys
chmod 600 instance/keys/*.pem
```

### 4.2 Key Rotation & Revocation
Administrators can rotate keys to limit cryptographic exposure:
```python
from app.forensics.report_signer import rotate_signing_key, revoke_signing_key

# Rotate key (archives old key in registry as ROTATED)
rot = rotate_signing_key(bits=2048, reason="Scheduled annual rotation")
print("New Active Key:", rot["new_key_id"])

# Revoke compromised key (blocks future verification of signatures under this key)
revoke_signing_key("KEY-2026-COMPROMISED", reason="Private key exposure event")
```

---

## 5. Production WSGI Deployment

### Option A: Windows Deployment with Waitress
```powershell
python -m pip install waitress
waitress-serve --listen=127.0.0.1:5000 wsgi:application
```

### Option B: Linux Deployment with Gunicorn & Systemd
Install Gunicorn:
```bash
pip install gunicorn
```

Run directly:
```bash
gunicorn --workers 4 --bind 127.0.0.1:5000 wsgi:application
```

Create Systemd Service (`/etc/systemd/system/forensicchain.service`):
```ini
[Unit]
Description=ForensicChain Digital Forensics Platform
After=network.target

[Service]
User=forensics
WorkingDirectory=/opt/forensics_app
Environment="PATH=/opt/forensics_app/venv/bin"
EnvironmentFile=/opt/forensics_app/.env
ExecStart=/opt/forensics_app/venv/bin/gunicorn --workers 4 --bind 127.0.0.1:5000 wsgi:application
Restart=always
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

---

## 6. Health Monitoring & Operational Verification
Automated uptime monitors probe the health check endpoint:
```bash
curl -f http://127.0.0.1:5000/health
```
Response format:
```json
{
  "app_name": "ForensicChain",
  "database": "connected",
  "ledger_blocks": 25,
  "status": "healthy",
  "timestamp_utc": "2026-11-14T20:50:00.000000",
  "version": "7.0.0"
}
```

---

## 7. Disaster Recovery & Backup Integrity
ForensicChain implements hardened backup creation and restoration procedures:
- Path traversal defense (`validate_safe_path`) prevents zip-slip attacks.
- Atomic file writing stages backups in `.tmp_backup_*` files before final rename.
- Database integrity checks (`PRAGMA integrity_check`) execute before backup packaging and after restore operations.
- Restores stage to isolated test folders; production overwrites require explicit administrator confirmation.

Management API:
```python
from pathlib import Path
from app.utils.backup import create_backup, verify_backup_integrity, restore_backup

# Create full cryptographically hashed backup
manifest = create_backup(admin_user="AutomatedScheduler")

# Verify backup integrity
result = verify_backup_integrity(Path(manifest["backup_dir"]))
assert result["is_valid"] is True
```

---

## 8. Role-Based Access Control (RBAC) Matrix

| Role | View Cases | Manage Cases | Upload Evidence | Analyze Evidence | Verify Hashes | Add Findings | View Blockchain | Generate Reports | Audit Logs | DR & Backup | Security Admin |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Administrator** | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| **Lead Investigator** | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | No | No | No |
| **Forensic Examiner** | Assigned Only | No | Assigned Only | Assigned Only | Assigned Only | Assigned Only | Yes | Assigned Only | No | No | No |
| **Auditor** | Yes | No | No | No | Yes | No | Yes | Yes | Yes | Yes | View Only |
| **Read-Only Reviewer** | Yes | No | No | No | No | No | Yes | No | No | No | No |

---

## 9. Forensic Non-Repudiation & Evidentiary Notice
> [!IMPORTANT]
> Cryptographic verification (SHA-256 hashes, RSA digital signatures, backward-hash chains, and blockchain custody ledgers) verifies **internal mathematical consistency and algorithmic integrity within the ForensicChain software environment**.  
>  
> Cryptographic verification **does NOT** independently prove that an external source file is genuine, complete, or unmanipulated prior to ingest, nor does it guarantee legal admissibility in any specific court or jurisdiction.
