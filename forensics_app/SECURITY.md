# ForensicChain Security Policy & Security Architecture
**Project:** Social Media and Messaging Application Forensic Analysis via Blockchain-Based Chain-of-Custody Verification for Corporate Insider-Threat Investigation  
**Software Version:** 7.0.0 (Phase 7 — Advanced Security Audit, Zero-Trust Architecture & Forensic Reliability)  
**Classification:** Corporate Forensic & Incident Response Infrastructure

---

## 1. Security Policy & Zero-Trust Architecture

ForensicChain implements a strict **Zero-Trust Architecture** based on the principle of *"Never Trust, Always Verify"*. Every request, internal invocation, and data access operation is subject to explicit identity authentication, case-level permission verification, and cryptographic integrity validation.

### 1.1 Core Principles
1. **Explicit Identity Verification:** Every interaction requires an authenticated session backed by strong credentials and bound to a unique `User.session_token`.
2. **Least Privilege Enforcement:** Users receive strictly bounded capabilities according to their assigned role and active case assignments. No investigator has blanket access across all enterprise matters.
3. **Defense-in-Depth:** Security controls are layered at the network boundary, HTTP transport, application routing, controller decorators, database ORM abstractions, and filesystem permission levels.
4. **Non-Destructive Evidence Handling:** Raw master evidence files are locked with filesystem read-only attributes (`stat.S_IREAD`), and analytical processors execute exclusively against isolated ephemeral working copies.
5. **Cryptographic Tamper-Evidence:** All administrative, evidence, and analytical actions are recorded in a SHA-256 backward-hash chained audit ledger and anchored to the cryptographic custody blockchain.

---

## 2. Threat Model & Adversarial Assumptions

ForensicChain's threat model specifically addresses the insider-threat investigation domain:

| Threat Actor | Motivation / Capability | Mitigation Controls |
|---|---|---|
| **Malicious Insider / Subject** | Attempt to modify custody logs, tamper with extracted messaging artifacts, delete case files, or access investigation files to prepare defenses. | Server-side case access validation (`@case_access_required`), read-only evidence files, SHA-256 tamper-evident audit ledger, blockchain ledger immutability checks. |
| **Rogue or Compromised Investigator** | Exceed authorized case purview, alter findings, plant synthetic evidence, or access unauthorized matters. | Separation of duties (Administrator vs. Lead vs. Examiner), attribution logging on notes and tasks, cryptographic verification logs, mandatory dual-sign-off workflows. |
| **Untrusted Network / Eavesdropper** | Session hijacking, replay attacks, man-in-the-middle packet sniffing. | SameSite=Lax session cookies, session invalidation on password change, POST-only CSRF tokens, TLS/HTTPS deployment requirements. |
| **Hostile Storage / Filesystem Tamperer** | Direct alteration of SQLite database records or raw files in `uploads/`. | Re-computed SHA-256 verification against master hashes, dual blockchain verification, pre/post restore PRAGMA integrity checks. |
| **Automated Brute-Force Bot** | Password credential stuffing against investigator accounts. | Sliding-window IP/user rate limiting (max 10 requests/min), 5-attempt account lockout (15-minute freeze), NIST 800-63B password complexity. |

---

## 3. Role-Based Access Control (RBAC) Matrix

ForensicChain enforces strict role segregation across five distinct tiers:

| Role | Case Creation | Evidence Upload | Run Analysis | Verify Hashes | Add Notes/Tasks | View Audit Logs | Manage Users | Verify RSA / Export |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Administrator** | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| **Lead Investigator** | Yes | Yes | Yes | Yes | Yes | No | No | Yes |
| **Forensic Examiner** | Assigned Only | Assigned Only | Assigned Only | Assigned Only | Assigned Only | No | No | Assigned Only |
| **Auditor** | View Only | No | No | Read-Only | Read-Only | Yes (Full) | No | Yes |
| **Read-Only Reviewer** | View Only | No | No | No | No | No | No | View Only |

### 3.1 Case-Level Boundary Enforcement (IDOR Defense)
In addition to role checks, access to any specific investigation case (`CASE-*`) requires that the examiner be explicitly assigned to that case in `CaseAssignment`. Administrators and Auditors maintain global review purview for governance. Any attempt by an unassigned investigator to access a case returns `HTTP 403 Forbidden` and records an unauthorized access attempt in the audit ledger.

---

## 4. Cryptographic Standards & Key Management

### 4.1 Cryptographic Algorithms
- **Evidence & File Digesting:** Deterministic SHA-256 (`hashlib.sha256`) executed chunk-by-chunk (64 KB buffers) to handle arbitrarily large forensic disk images.
- **Password Protection:** PBKDF2 with SHA-256 iterations (`werkzeug.security.generate_password_hash`), salt-protected.
- **Audit Ledger Hash Chain:** SHA-256 backward hash chain computed over canonical JSON (`separators=(',', ':')`, `sort_keys=True`) linking event $N$ to the hash of event $N-1$.
- **Digital Report Signing:** RSA 2048-bit keypairs utilizing PKCS#1 v1.5 padding and SHA-256 hashing.
- **Blockchain Chain-of-Custody:** SHA-256 block hashing recalculating `index`, `previous_hash`, `timestamp`, `evidence_id`, `action`, `actor`, and `event_detail`.

### 4.2 RSA Key Lifecycle & Trust Registry
- **Key Generation & Storage:** 2048-bit RSA keys generated into `instance/keys/` with filesystem permissions restricted to the current process owner (`0o600`).
- **Key Registry:** `instance/keys/trusted_keys.json` tracks active, rotated, and revoked keys with public key SHA-256 fingerprints, creation timestamps, and reason metadata.
- **Key Rotation:** Administrators can rotate keys without invalidating historical reports. Rotated keys remain in the registry in `ROTATED` status to verify previously signed reports.
- **Key Revocation:** Compromised keys can be marked `REVOKED`. The 6-stage report verification engine automatically rejects signatures generated by revoked keys.
- **6-Stage Report Verification:**
  1. PDF file existence and readability.
  2. Byte-level recalculated SHA-256 matches signed report metadata.
  3. RSA PKCS#1 v1.5 cryptographic signature verification against public key.
  4. Public key fingerprint validation and active/rotated status confirmation in trusted registry (revoked keys rejected).
  5. Evidence inventory SHA-256 re-verification against stored evidence records.
  6. Sequential blockchain chain-of-custody verification linking case evidence to ledger blocks.

---

## 5. Evidence Integrity & Working Copy Isolation

ForensicChain adheres to the guidelines of **ISO/IEC 27037:2012** (Guidelines for identification, collection, acquisition, and preservation of digital evidence):
1. **Read-Only Master Preservation:** Upon upload, the source evidence file in `uploads/` is immediately hardened with filesystem read-only attributes (`make_evidence_read_only()`).
2. **Analysis Working Copies:** Analysis tasks never touch master files. The system creates an isolated working copy in `uploads/working_copies/` using `get_analysis_working_copy(evidence)`. All parsing, extraction, and regex routines execute against this copy.
3. **Multi-Attribute Authentication:** Verification checks examine physical file size, live SHA-256 digest, acquisition metadata, examiner attribution, and duplicate hash submissions (`verify_evidence_advanced()`).
4. **Verification Status States:**
   - `VERIFIED`: File size and SHA-256 match recorded acquisition parameters.
   - `MODIFIED`: Calculated hash or size differs from baseline (indicates corruption or tampering).
   - `MISSING`: Target file is absent from storage volume.
   - `INVALID`: Evidence record is corrupted or metadata missing.
   - `PENDING_VERIFICATION`: Newly ingested evidence awaiting primary verification.

---

## 6. Safe Backup & Disaster Recovery Architecture

The disaster recovery engine provides enterprise-grade data protection without exposing secrets or creating security vulnerabilities:
- **Path Traversal Defense:** `validate_safe_path()` checks every archive entry against zip-slip and relative traversal patterns (`../`, absolute paths, drive letters).
- **Malicious Entry Filtering:** Executable binaries (`.exe`, `.bat`, `.sh`, `.vbs`, `.dll`) and system files are prohibited from archive extraction.
- **Atomic Backup Staging:** Backups are written to temporary staging files (`.tmp_backup_*`) and atomically renamed upon successful completion, preventing partial backups from being restored.
- **Database Integrity Pragma:** `PRAGMA integrity_check` is executed prior to backup archiving and immediately post-restoration.
- **Confirmation Safety Gate:** Restores require explicit administrative confirmation; the platform never automatically overwrites live operational data.

---

## 7. Vulnerability Disclosure & Incident Reporting

If you identify a security vulnerability in ForensicChain:
1. **Do not disclose publicly.** Avoid posting vulnerability details in public issues, discussions, or social media.
2. **Report Privately:** Email details to `security@forensicchain.internal` or contact the designated Corporate Incident Response Team.
3. **Include Reproduction Steps:** Provide a detailed proof of concept, affected component, and environment details.
4. **Response SLA:** The security engineering team acknowledges reports within 24 hours and provides triage remediation timelines within 72 hours.

---

## 8. Evidentiary & Legal Disclaimer

> [!IMPORTANT]
> **Technical Verification vs. Judicial Admissibility:**  
> Cryptographic verification (SHA-256 hashes, RSA digital signatures, backward-hash chains, and blockchain custody ledgers) verifies **internal mathematical consistency and algorithmic integrity within the ForensicChain software environment**.  
>  
> Cryptographic verification **does NOT** independently prove that an external source file is genuine, complete, or unmanipulated prior to ingest, nor does it guarantee legal admissibility in any specific court or jurisdiction. Legal admissibility depends on procedural chain of custody, acquisition methodology, examiner credentials, jurisdictional rules of evidence (e.g., Federal Rules of Evidence Rule 901/902), and court discretion.
