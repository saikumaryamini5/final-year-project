# ForensicChain — Digital Forensics Investigation Platform

> **Social Media & Messaging Application Forensic Analysis via Blockchain-Based Chain-of-Custody Verification for Corporate Insider-Threat Investigation**

---

> 🛡️ **ForensicChain Version 7.0.0 — Phase 7 (Advanced Security Audit, Zero-Trust Architecture & Forensic Reliability)**  
> ForensicChain is an enterprise-grade digital forensics platform implementing an end-to-end zero-trust architecture, automated SHA-256 cryptographic chain-of-custody tracking, tamper-evident audit ledger with backward-hash chaining, 2048-bit RSA PKCS#1 v1.5 report signing with trusted key rotation and revocation registries, messaging artifact extraction (WhatsApp, Telegram, EML, CSV), behavioral insider-threat scoring (0–100), interactive Vis.js relationship graphs, data exfiltration pathway reconstruction, disaster recovery path traversal defense, and court-ready 15-section forensic reliability PDF reports adhering to ISO/IEC 27037 standards.  
>  
> *Evidentiary Notice:* All cryptographic verifications confirm internal algorithmic consistency and chain-of-custody integrity within the software environment; they do not independently attest to pre-ingest authenticity or guarantee judicial admissibility. Raw evidence files are preserved byte-for-byte under filesystem read-only locks, with analytical tasks staged strictly in isolated ephemeral working copies.

---

## Capabilities Overview

| Module | Features | Status |
|---|---|---|
| **Overview Dashboard** | Real-time forensic statistics, active cases, evidence counts, system activity stream | ✅ Complete (Phase 1) |
| **Evidence Management** | Whitelisted upload (never executed), UUID storage, baseline SHA-256 calculation | ✅ Complete (Phase 1) |
| **Cryptographic Ledger** | Sequential SHA-256 block hashing, Genesis Block #0, link integrity check | ✅ Complete (Phase 2) |
| **Ledger Verification Engine** | Detects data modifications, deleted blocks, and reordered records | ✅ Complete (Phase 2) |
| **Evidence SHA-256 Re-Verification** | Live disk re-hashing vs stored baseline; unambiguous PASS / FAIL status | ✅ Complete (Phase 3) |
| **Differential File Comparison** | Original vs candidate byte/size/hash comparative analysis | ✅ Complete (Phase 3) |
| **Forensic Custody Timeline** | Sequential custody events correlated with cryptographic ledger seals | ✅ Complete (Phase 3) |
| **Audit Log Export** | RFC 4180 CSV and schema-validated JSON audit trail downloads | ✅ Complete (Phase 3) |
| **Forensic Report Generation** | Automated court-ready PDF generation with PASS/FAIL stamp & attestation | ✅ Complete (Phase 3) |
| **Messaging Artifact Extraction** | WhatsApp .txt, Telegram JSON, EML email, and CSV communications parser | ✅ Complete (Phase 4) |
| **Insider Threat Detection** | Heuristic detection (sensitive data, off-hours, exfiltration), 0–100 risk scoring | ✅ Complete (Phase 4) |
| **Cross-Platform Correlation** | Shared file hashes, URLs, entities, and temporal clusters across platforms | ✅ Complete (Phase 4) |
| **Investigation Case Management** | Case creation, evidence linking, field notes, formal findings, ledger-sealed | ✅ Complete (Phase 4) |
| **Interactive Relationship Graph** | Vis.js interactive graph (employees, files, external contacts, URLs, cases, ledger blocks) | ✅ Complete (Phase 5) |
| **Exfiltration Pathway Reconstruction** | 4-stage pipeline (staging, transmission, cloud, egress) with confirmed vs hypothesis tags | ✅ Complete (Phase 5) |
| **Behavioral Analytics Engine** | Off-hours ratio, external contact volume, keyword density, transparent baseline handling | ✅ Complete (Phase 5) |
| **Multi-Case Intelligence Correlation** | Cross-case shared URLs, identical attachment hashes, common external contacts | ✅ Complete (Phase 5) |
| **Multi-Source Forensic Timeline** | Unified UTC chronological filtering across platforms, evidence, cases, and block seals | ✅ Complete (Phase 5) |
| **16-Section Investigation PDF Report** | Court-admissible ReportLab PDF covering all 16 required sections with examiner sign-off | ✅ Complete (Phase 5) |
| **Role-Based Access Control (RBAC)** | 5-tier access control (Admin, Lead, Examiner, Auditor, Reviewer) enforced server-side | ✅ Complete (Phase 6) |
| **Collaborative Case Management** | Investigator assignment, collaborative notes, structured findings, and task tracking | ✅ Complete (Phase 6) |
| **Digital Report Signing (RSA-2048)** | PKCS#1 v1.5 SHA-256 digital signature generation and public-key verification | ✅ Complete (Phase 6) |
| **Disaster Recovery & Backup** | Cryptographic backup manifests, isolated restore staging, DB integrity validation | ✅ Complete (Phase 6) |
| **Zero-Trust Access Control** | Session tokens, sliding rate limiting, 5-attempt account lockout, POST-only logout | ✅ Complete (Phase 7) |
| **Default Credential Removal** | Environment provisioning (`INITIAL_ADMIN_PASSWORD`), mandatory initial password reset | ✅ Complete (Phase 7) |
| **Tamper-Evident Audit Hash Chain** | SHA-256 backward hash chain on canonical JSON; detects insertions, edits, deletions | ✅ Complete (Phase 7) |
| **Blockchain Custody Chain Reliability** | Evidence-specific custody chain verification, full ledger verification export | ✅ Complete (Phase 7) |
| **RSA Key Lifecycle & Trust Registry** | Key rotation, revocation status in `trusted_keys.json`, 6-stage verification engine | ✅ Complete (Phase 7) |
| **Read-Only Evidence Preservation** | Filesystem read-only lock (`chmod 0o444`), analysis working copy isolation | ✅ Complete (Phase 7) |
| **Disaster Recovery Security** | Path traversal defense (zip-slip), malicious file filtering, atomic write staging | ✅ Complete (Phase 7) |
| **Security Dashboard & Reporting** | Live `/admin/security` metrics, 15-section Forensic Reliability PDF report | ✅ Complete (Phase 7) |

---

## Project Structure

```
forensics_app/
├── run.py                               # Application entry point
├── config.py                            # Multi-environment configuration (v7.0.0)
├── wsgi.py                              # Production WSGI application wrapper
├── requirements.txt                     # Dependencies (Flask, SQLAlchemy, ReportLab, cryptography)
├── README.md                            # Comprehensive system documentation
├── SECURITY.md                          # Security policy, threat model & RBAC matrix
├── DEPLOYMENT.md                        # Production deployment and operations guide
├── run_validation_report.py             # Phase 2 test suite runner (9 tests)
├── run_phase3_validation_report.py      # Phase 3 test suite runner (12 tests)
├── run_phase4_validation_report.py      # Phase 4 test suite runner (15 tests)
├── run_phase5_validation_report.py      # Phase 5 test suite runner (22 tests)
├── run_phase6_validation_report.py      # Phase 6 test suite runner (25 tests)
├── run_phase7_validation_report.py      # Phase 7 security audit test runner (20 tests)
├── instance/
│   ├── forensics.db                     # SQLite database (WAL mode)
│   └── keys/
│       ├── report_signing_key.pem       # RSA 2048-bit private key (chmod 600)
│       ├── report_verifying_key.pem     # RSA 2048-bit public key
│       └── trusted_keys.json            # Key registry (active, rotated, revoked keys)
├── app/
│   ├── __init__.py                      # Application factory, migrations & zero-trust seeding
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
│   │   ├── user.py                      # User & cryptographic AuditLog models
│   │   ├── evidence.py                  # Evidence & EvidenceVerificationLog models
│   │   ├── custody.py                   # CustodyEvent model
│   │   ├── investigation.py             # Investigation, CaseAssignment, Note, Finding, Task models
│   │   └── __init__.py
│   ├── routes/
│   │   ├── main.py                      # Dashboard & global timeline
│   │   ├── auth.py                      # Login, logout (POST), rate limiting, password reset
│   │   ├── admin.py                     # Security dashboard, audit hash verification, backups
│   │   ├── evidence.py                  # Evidence upload, advanced verification, comparison, PDF
│   │   ├── blockchain.py                # Ledger dashboard, custody verification, API, exports
│   │   ├── custody.py                   # Chain of custody views
│   │   ├── investigation.py             # Threat dashboard, graph, pathways, multi-case, timeline, PDF
│   │   ├── analysis.py                  # Forensic analysis overview
│   │   ├── reports.py                   # System audit exports & report verifier
│   │   ├── settings.py                  # Application configuration & roadmap
│   │   └── __init__.py
│   ├── utils/
│   │   ├── security.py                  # RBAC decorators, rate limiter, password validator, session invalidator
│   │   ├── audit.py                     # Backward-hash chained audit logger & verification engine
│   │   ├── backup.py                    # Disaster recovery, path traversal defense, integrity pragma
│   │   ├── file_utils.py                # Safe file upload, hashing utilities
│   │   ├── forensics.py                 # Multi-attribute verification, read-only locking, working copies
│   │   └── __init__.py
│   ├── templates/                       # Jinja2 contextual auto-escaping templates
│   ├── static/                          # Dark cybersecurity UI styles and client scripts
│   └── uploads/                         # Master evidence repository & working copies
└── tests/
    ├── test_phase1_validation.py        # 3 Phase 1 foundation test cases
    ├── test_phase2_validation.py        # 9 Phase 2 blockchain ledger test cases
    ├── test_phase3_validation.py        # 12 Phase 3 evidence verification test cases
    ├── test_phase4_validation.py        # 15 Phase 4 threat scoring & case test cases
    ├── test_phase5_validation.py        # 22 Phase 5 graph & exfiltration test cases
    ├── test_phase6_validation.py        # 25 Phase 6 collaboration & backup test cases
    └── test_phase7_validation.py        # 20 Phase 7 security & zero-trust test cases
```

---

## Installation & Execution (Windows / Linux)

### 1. Prerequisites
- Python 3.10+ (tested on Python 3.14)
- Modern web browser (Chrome, Edge, Firefox)

### 2. Virtual Environment Setup
```powershell
cd d:\project\forensics_app
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 3. Provision Initial Administrator
```powershell
# Set initial admin credentials via environment
$env:INITIAL_ADMIN_USERNAME = "admin"
$env:INITIAL_ADMIN_PASSWORD = "InitialAdminSecurePassword123!"
```

### 4. Execute Automated Validation Test Suites
All tests run against isolated in-memory or temporary SQLite databases and directories, never touching production data:
```powershell
# Phase 1: Foundation Tests (3 tests)
python -m unittest tests.test_phase1_validation

# Phase 2: Cryptographic Ledger Tests (9 tests)
python run_validation_report.py

# Phase 3: Forensic Integrity & Verification Tests (12 tests)
python run_phase3_validation_report.py

# Phase 4: Artifact Extraction & Threat Detection (15 tests)
python run_phase4_validation_report.py

# Phase 5: Relationship Graph & Exfiltration Pathways (22 tests)
python run_phase5_validation_report.py

# Phase 6: Collaboration, RBAC & Backup Tests (25 tests)
python run_phase6_validation_report.py

# Phase 7: Advanced Security Audit & Zero-Trust Validation (20 tests)
python run_phase7_validation_report.py

# Full Regression Suite (106 tests across all 7 phases)
python -m unittest discover -s tests -p "test_*.py"
```

### 5. Launch the Platform
```powershell
python run.py
```
Access the application at **`http://127.0.0.1:5000`**.  
Navigate to **Security Dashboard** at `http://127.0.0.1:5000/admin/security`.

---

## Test Execution Summary (106 Tests Across 7 Phases)

| Phase | Test Suite | Focus Area | Tests | Status |
|---|---|---|:---:|:---:|
| **Phase 1** | `test_phase1_validation.py` | Framework initialization, DB models, baseline routing | 3 | **100% PASS** |
| **Phase 2** | `test_phase2_validation.py` | Genesis block, SHA-256 block hashing, chain verification | 9 | **100% PASS** |
| **Phase 3** | `test_phase3_validation.py` | Live evidence re-hashing, differential comparisons, audit exports | 12 | **100% PASS** |
| **Phase 4** | `test_phase4_validation.py` | Artifact extraction, 0–100 threat scoring, cross-platform correlation | 15 | **100% PASS** |
| **Phase 5** | `test_phase5_validation.py` | Vis.js relationship graph, exfiltration pathways, behavioral profiles | 22 | **100% PASS** |
| **Phase 6** | `test_phase6_validation.py` | RBAC matrix, collaborative notes/tasks, RSA signing, disaster recovery | 25 | **100% PASS** |
| **Phase 7** | `test_phase7_validation.py` | OWASP Top 10 defense, zero-trust auth, audit hash chain, key lifecycle | 20 | **100% PASS** |
| **Total** | **Full Regression** | **End-to-End Enterprise Forensic Platform** | **106** | **100% PASS** |

---

## Legal & Evidentiary Disclaimer

> [!IMPORTANT]
> **Internal Consistency vs. External Judicial Admissibility:**  
> The cryptographic mechanisms implemented within ForensicChain (including SHA-256 digests, backward-hash audit chains, RSA-2048 PKCS#1 v1.5 digital signatures, and blockchain custody blocks) mathematically verify that data stored within the platform has not been modified since ingest.  
>  
> Cryptographic verification **does NOT** independently prove that raw evidence originated from an authentic third-party source prior to acquisition, nor does it guarantee legal admissibility in any court of law. Admissibility requires strict adherence to physical chain-of-custody protocols, acquisition under ISO/IEC 27037 standards, qualified expert testimony, and judicial evaluation under applicable evidentiary statutes (e.g., US FRE 901/902, UK PACE s.69).
