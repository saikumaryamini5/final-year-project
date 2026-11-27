import os
import unittest
import time
import io

suites = [
    ('Suite 1: Foundation', 'tests.test_phase1_validation'),
    ('Suite 2: Blockchain Ledger', 'tests.test_phase2_validation'),
    ('Suite 3: Forensic Verification', 'tests.test_phase3_validation'),
    ('Suite 4: Threat Intelligence', 'tests.test_phase4_validation'),
    ('Suite 5: Graphs & Exfiltration', 'tests.test_phase5_validation'),
    ('Suite 6: Collaboration & RBAC', 'tests.test_phase6_validation'),
    ('Suite 7: Zero-Trust Security', 'tests.test_phase7_validation'),
    ('Suite 8: Auth Repair & OTP', 'tests.test_authentication_repair'),
    ('Suite 9: DB Path Hardening', 'tests.test_database_path_fix'),
    ('Suite 10: Final Stabilization', 'tests.test_final_stabilization'),
    ('Suite 11: Live Corrections', 'tests.test_live_correction'),
    ('Suite 12: Isolation & Repair', 'tests.test_data_isolation_and_blockchain_repair'),
    ('Suite 13: Inv & Evidence Repair', 'tests.test_investigation_workflow_repair'),
]

loader = unittest.TestLoader()
devnull = io.StringIO()
runner = unittest.TextTestRunner(verbosity=0, stream=devnull)

total_tests = 0
total_failures = 0
total_errors = 0
total_time = 0.0

print("=" * 75)
print(f"{'Suite Name':<32} | {'Tests':<6} | {'Errors':<8} | {'Status':<8} | {'Time':<7}")
print("=" * 75)

for name, module_name in suites:
    suite = loader.loadTestsFromName(module_name)
    t0 = time.time()
    result = runner.run(suite)
    elapsed = time.time() - t0

    n_tests = result.testsRun
    n_err = len(result.failures) + len(result.errors)
    status = 'PASS' if n_err == 0 else 'FAIL'

    total_tests += n_tests
    total_failures += len(result.failures)
    total_errors += len(result.errors)
    total_time += elapsed

    print(f"{name:<32} | {n_tests:<6} | {n_err:<8} | {status:<8} | {elapsed:.3f}s")

print("=" * 75)
overall_status = "100% PASS" if (total_failures + total_errors) == 0 else "FAILURES"
print(f"{'TOTAL REGRESSION SUMMARY':<32} | {total_tests:<6} | {total_failures + total_errors:<8} | {overall_status:<8} | {total_time:.3f}s")
print("=" * 75)
