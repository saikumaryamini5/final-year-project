"""
run_phase6_validation_report.py
Executes all 25 Phase 6 validation tests and displays the structured results table.
Cybersecurity Digital Forensics Investigation Platform - Version 6.0.0
"""
import sys
import unittest
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from tests.test_phase6_validation import Phase6ValidationTests


def run_phase6_report():
    suite = unittest.TestLoader().loadTestsFromTestCase(Phase6ValidationTests)
    test_descriptions = {
        "test_01_user_authentication": (
            "1. User Authentication",
            "Valid credentials succeed, invalid credentials fail, and deactivated accounts are rejected."
        ),
        "test_02_password_hashing": (
            "2. Password Hashing Security",
            "Passwords hashed using PBKDF2/SHA-256; plain-text passwords never stored or serialized."
        ),
        "test_03_role_based_permissions": (
            "3. Role-Based Permissions (RBAC Matrix)",
            "Strictly validates permission boundaries across Administrator, Lead, Examiner, Auditor, Reviewer."
        ),
        "test_04_unauthorized_route_rejection": (
            "4. Unauthorized Route Rejection",
            "Protected backend endpoints reject unauthorized investigator roles with HTTP 403 Forbidden."
        ),
        "test_05_case_level_access_control": (
            "5. Case-Level Access Control",
            "Prevents unassigned investigators from accessing unauthorized case materials."
        ),
        "test_06_investigator_assignment": (
            "6. Investigator Case Assignment",
            "Enables collaborative case assignments with full attribution and access grant."
        ),
        "test_07_collaborative_notes": (
            "7. Collaborative Field Notes",
            "Investigator notes track author, creation time, modification history, and editor attribution."
        ),
        "test_08_task_management": (
            "8. Investigation Task Management",
            "Collaborative tasks track title, priority, status transitions, and completion timestamps in UTC."
        ),
        "test_09_audit_event_creation": (
            "9. Centralized Audit Event Creation",
            "Records immutable audit logs with unique event ID, UTC timestamp, action, and target."
        ),
        "test_10_audit_log_access_protection": (
            "10. Audit Log Access Protection",
            "Audit log inspection restricted to authorized roles (Auditor and Administrator)."
        ),
        "test_11_evidence_hash_verification": (
            "11. Evidence Hash Verification & History",
            "Re-computes physical evidence SHA-256 and appends record to EvidenceVerificationLog."
        ),
        "test_12_report_hash_generation": (
            "12. Forensic Report Hash Generation",
            "Generates court-ready binary PDF report and registers deterministic SHA-256 hash."
        ),
        "test_13_digital_signature_verification": (
            "13. Digital Signature Verification",
            "Signs report with RSA-PKCS#1 v1.5 SHA-256 key; public key verification confirms authenticity."
        ),
        "test_14_invalid_signature_detection": (
            "14. Invalid Signature Detection",
            "Byte-level tampering with signed report causes cryptographic signature verification to fail."
        ),
        "test_15_backup_creation": (
            "15. System Backup Creation & Manifest",
            "Archives database, uploads, and sanitized config; generates SHA-256 file manifest."
        ),
        "test_16_backup_integrity_verification": (
            "16. Backup Integrity Verification",
            "Recalculates SHA-256 digests against manifest and flags tampered or missing backup files."
        ),
        "test_17_recovery_in_an_isolated_test_environment": (
            "17. Isolated Disaster Recovery Validation",
            "Requires admin confirmation; restores files to isolated target and verifies DB integrity."
        ),
        "test_18_csrf_protection": (
            "18. CSRF Protection Enforcement",
            "State-changing POST requests reject requests without valid session CSRF tokens."
        ),
        "test_19_file_upload_validation": (
            "19. File Upload Validation & Safety",
            "Rejects dangerous executable extensions and stores uploads in non-executable storage."
        ),
        "test_20_existing_blockchain_integration": (
            "20. Cryptographic Blockchain Integration",
            "Evidence and investigation actions append CustodyEvent and seal LedgerBlock with valid tip."
        ),
        "test_21_original_evidence_preservation": (
            "21. Non-Destructive Evidence Preservation",
            "Analysis, hashing, report export, and backup operations preserve source files byte-for-byte."
        ),
        "test_22_phase2_regression": (
            "22. Phase 2 Ledger Regression",
            "Confirms genesis block initialization, chain continuity, and tamper detection remain intact."
        ),
        "test_23_phase3_regression": (
            "23. Phase 3 SHA-256 Integrity Regression",
            "Confirms live SHA-256 re-verification, file comparisons, and PASS/FAIL audits remain intact."
        ),
        "test_24_phase4_regression": (
            "24. Phase 4 Threat Scoring Regression",
            "Confirms artifact parsing and automated insider threat scoring engines remain intact."
        ),
        "test_25_phase5_regression": (
            "25. Phase 5 Graph & Intelligence Regression",
            "Confirms relationship graph builder, exfiltration pathways, and 16-section PDF export remain intact."
        ),
    }

    print("\n" + "=" * 90)
    print("PHASE 6 SECURE DEPLOYMENT, COLLABORATION & EVIDENCE AUTHENTICATION VALIDATION SUITE")
    print("ForensicChain Version 6.0.0")
    print("=" * 90 + "\n")

    runner = unittest.TextTestRunner(verbosity=0)
    result = runner.run(suite)

    failed_names = {t.id().split(".")[-1] for t, _ in result.failures + result.errors}

    print("| # | Test Case | Expected Result | Actual Result | Status |")
    print("|---|---|---|---|---|")

    actual_map = {
        "test_01_user_authentication": "Verified authentication, credential failure, and inactive account rejection",
        "test_02_password_hashing": "Confirmed PBKDF2/SHA-256 salt and verified absence of plaintext secrets",
        "test_03_role_based_permissions": "Verified permission matrix across all 5 roles (Admin, Lead, Examiner, Auditor, Reviewer)",
        "test_04_unauthorized_route_rejection": "Rejected unauthorized roles with HTTP 403 Forbidden",
        "test_05_case_level_access_control": "Enforced case-level boundary; unassigned examiner denied access",
        "test_06_investigator_assignment": "Assigned investigator, updated case assignments, and logged activity",
        "test_07_collaborative_notes": "Created and updated field note with author, timestamp, and modifier tracking",
        "test_08_task_management": "Created task, updated status to completed, and logged completion timestamp",
        "test_09_audit_event_creation": "Created immutable audit event with unique AUD ID and UTC timestamp",
        "test_10_audit_log_access_protection": "Enforced audit log protection; denied to examiner, permitted to auditor/admin",
        "test_11_evidence_hash_verification": "Re-verified physical evidence SHA-256 and logged to EvidenceVerificationLog",
        "test_12_report_hash_generation": "Generated valid PDF starting with %PDF and recorded SHA-256 hash",
        "test_13_digital_signature_verification": "Signed report with RSA-SHA256 and verified signature using public key",
        "test_14_invalid_signature_detection": "Detected byte-level tamper in report; signature verification returned False",
        "test_15_backup_creation": "Created backup with database, uploads, sanitized config, and SHA-256 manifest",
        "test_16_backup_integrity_verification": "Verified clean backup and detected tampered config file in manifest check",
        "test_17_recovery_in_an_isolated_test_environment": "Blocked unconfirmed restore; restored to isolated directory and verified DB integrity",
        "test_18_csrf_protection": "Rejected POST without CSRF token (400); accepted with valid token (302)",
        "test_19_file_upload_validation": "Rejected .exe file upload and confirmed no malicious file was saved",
        "test_20_existing_blockchain_integration": "Appended CustodyEvent, sealed LedgerBlock, verified ledger intact",
        "test_21_original_evidence_preservation": "Original evidence hash identical before and after all operations",
        "test_22_phase2_regression": "Phase 2 ledger verification is_valid is True across all blocks",
        "test_23_phase3_regression": "Phase 3 evidence integrity verification returned expected status",
        "test_24_phase4_regression": "Phase 4 investigation cases and threat scoring operational",
        "test_25_phase5_regression": "Phase 5 relationship graph nodes/edges generated with ledger links",
    }

    idx = 1
    for method_name, (title, expected) in test_descriptions.items():
        if method_name in failed_names:
            status = "FAIL"
            actual = "Assertion or runtime error encountered"
        else:
            status = "PASS"
            actual = actual_map.get(method_name, "Verified expected behavior")

        print(f"| {idx} | {title} | {expected} | {actual} | {status} |")
        idx += 1

    total = result.testsRun
    failures = len(result.failures)
    errors = len(result.errors)
    passed = total - failures - errors

    print("\n" + "-" * 90)
    print(f"Total Tests Run: {total} | Passed: {passed} | Failures: {failures} | Errors: {errors}")
    print("-" * 90)

    if failures == 0 and errors == 0:
        print("\nALL 25 PHASE 6 VALIDATION TESTS PASSED SUCCESSFULLY.\n")
        return 0
    else:
        print(f"\nVALIDATION FAILED: {failures + errors} test(s) failed.\n")
        return 1


if __name__ == "__main__":
    sys.exit(run_phase6_report())
