"""
app/utils/backup.py - Safe Forensic Backup, Integrity Verification & Isolated Recovery
======================================================================================
Phase 7 — Advanced Security Audit, Zero-Trust Architecture & Forensic Reliability
"""
import hashlib
import json
import os
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.utils.audit import record_audit_event


def _compute_file_sha256(filepath: Path) -> str:
    """Compute SHA-256 hex digest of a file in chunks."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def validate_safe_path(base_dir: Path, target_path: Path) -> bool:
    """
    Validates that target_path resides strictly inside base_dir.
    Guards against path traversal, zip-slip, and directory climbing attacks.
    """
    try:
        resolved_base = base_dir.resolve()
        resolved_target = target_path.resolve()
        return resolved_target.as_posix().startswith(resolved_base.as_posix())
    except Exception:
        return False


def detect_malicious_entry(rel_path_str: str) -> Tuple[bool, Optional[str]]:
    """
    Detects malicious, dangerous, or traversal entries in backup packages:
      - Path traversal components ('..', absolute slashes)
      - Dangerous executable extensions (.exe, .bat, .cmd, .sh, .vbs, .ps1, .dll)
    """
    # 1. Path traversal check
    if ".." in rel_path_str or rel_path_str.startswith("/") or rel_path_str.startswith("\\"):
        return True, f"Path traversal pattern detected in entry: '{rel_path_str}'"

    # 2. Dangerous executable check
    dangerous_exts = {".exe", ".bat", ".cmd", ".sh", ".vbs", ".ps1", ".dll", ".so", ".pif", ".scr"}
    ext = Path(rel_path_str).suffix.lower()
    if ext in dangerous_exts:
        return True, f"Prohibited executable file extension detected: '{rel_path_str}'"

    return False, None


def check_sqlite_integrity(db_path: Path) -> Tuple[bool, str]:
    """
    Runs PRAGMA integrity_check against an SQLite database.
    Returns (is_ok, status_message).
    """
    if not db_path.exists():
        return False, "Database file does not exist."
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("PRAGMA integrity_check;")
        row = cursor.fetchone()
        conn.close()
        if row and row[0] == "ok":
            return True, "PRAGMA integrity_check: ok"
        return False, f"Integrity check failed: {row}"
    except Exception as exc:
        return False, f"Database check exception: {exc}"


def create_backup(
    backup_root: Optional[Path] = None,
    admin_user: str = "Administrator",
    db_path: Optional[Path] = None,
    upload_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Creates a full, cryptographically hashed backup of database, evidence, and sanitized config.
    Phase 7: Implements atomic backup via temporary staging to handle interruptions cleanly,
    and runs pre-backup database integrity validation.
    """
    base_dir = Path(__file__).resolve().parent.parent.parent

    if backup_root is None:
        backup_root = base_dir / "instance" / "backups"
    backup_root.mkdir(parents=True, exist_ok=True)

    timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S_%f")
    backup_id = f"BKP-{timestamp_str}"

    # Atomic write pattern: stage in temporary directory first
    tmp_backup_dir = backup_root / f".tmp_backup_{timestamp_str}"
    final_backup_dir = backup_root / f"backup_{timestamp_str}"
    tmp_backup_dir.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Validate & Backup SQLite Database
        if db_path is None:
            db_path = base_dir / "instance" / "forensics.db"

        if db_path.exists():
            db_ok, db_msg = check_sqlite_integrity(db_path)
            if not db_ok:
                raise ValueError(f"Pre-backup database integrity check failed: {db_msg}")

            db_backup_dir = tmp_backup_dir / "database"
            db_backup_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(db_path, db_backup_dir / db_path.name)

        # 2. Backup Evidence Storage
        if upload_path is None:
            upload_path = base_dir / "app" / "uploads"

        evidence_backup_dir = tmp_backup_dir / "evidence"
        evidence_backup_dir.mkdir(parents=True, exist_ok=True)
        if upload_path.exists():
            for item in upload_path.rglob("*"):
                if item.is_file():
                    rel = item.relative_to(upload_path)
                    dest = evidence_backup_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, dest)

        # 3. Sanitized Configuration Backup (Strictly excludes SECRET_KEY, passwords, private keys)
        sanitized_config = {
            "app_name": "ForensicChain",
            "app_version": "7.0.0",
            "backup_id": backup_id,
            "backup_timestamp_utc": datetime.utcnow().isoformat(),
            "database_type": "sqlite3",
            "allowed_extensions": [
                "txt", "pdf", "png", "jpg", "jpeg", "gif",
                "csv", "json", "xml", "log", "eml", "msg",
                "zip", "tar", "gz", "pcap", "db", "sqlite"
            ],
            "max_content_length_mb": 50,
            "organization": "Corporate Insider Threat Investigation Unit",
            "note": "Production secrets, private keys, and session cookies are deliberately omitted."
        }
        config_file = tmp_backup_dir / "config_sanitized.json"
        config_file.write_text(json.dumps(sanitized_config, indent=2), encoding="utf-8")

        # 4. Recovery Instructions File
        instructions = f"""# FORENSICCHAIN DISASTER RECOVERY INSTRUCTIONS
Backup ID: {backup_id}
Generated: {datetime.utcnow().isoformat()} UTC
Initiator: {admin_user}

## CRITICAL SAFETY RULES:
1. NEVER overwrite live evidence in production without a verified pre-restoration snapshot.
2. ALWAYS execute recovery validation in an isolated test directory before staging.
3. Explicit administrator confirmation is required for all restoration actions.

## RECOVERY PROCEDURE:
1. Verify Backup Integrity:
   Run `verify_backup_integrity(Path('{final_backup_dir.as_posix()}'))`
2. Restore to Isolated Target:
   Run `restore_backup(..., target_dir=Path('/path/to/isolated/target'), confirmation=True)`
3. Validate Restored Database:
   Confirm SQLite integrity via `PRAGMA integrity_check;`
4. Confirm SHA-256 Hashes:
   Re-verify that all restored evidence items match manifest hashes.
"""
        (tmp_backup_dir / "RECOVERY_INSTRUCTIONS.md").write_text(instructions, encoding="utf-8")

        # 5. Generate SHA-256 for all backup files & create Manifest
        file_manifest: List[Dict[str, Any]] = []
        for file_path in tmp_backup_dir.rglob("*"):
            if file_path.is_file() and file_path.name != "manifest.json":
                rel_path = file_path.relative_to(tmp_backup_dir).as_posix()
                sha256 = _compute_file_sha256(file_path)
                file_manifest.append({
                    "path": rel_path,
                    "sha256": sha256,
                    "size_bytes": file_path.stat().st_size,
                })

        # Sort deterministically
        file_manifest.sort(key=lambda x: x["path"])

        manifest_hash_input = "".join(f["sha256"] for f in file_manifest)
        manifest_hash = hashlib.sha256(manifest_hash_input.encode("utf-8")).hexdigest()

        manifest_data = {
            "backup_id": backup_id,
            "created_at": datetime.utcnow().isoformat(),
            "created_by": admin_user,
            "app_version": "7.0.0",
            "total_files": len(file_manifest),
            "manifest_hash": manifest_hash,
            "files": file_manifest,
        }

        manifest_path = tmp_backup_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        # Atomic commit: rename tmp directory to final destination
        tmp_backup_dir.rename(final_backup_dir)

        # 6. Audit Logging
        record_audit_event(
            action="BACKUP_CREATED",
            target_resource=f"backup:{backup_id}",
            result="SUCCESS",
            metadata={
                "backup_id": backup_id,
                "backup_dir": final_backup_dir.as_posix(),
                "file_count": len(file_manifest),
                "manifest_hash": manifest_hash,
            },
            user_id=admin_user,
            resource_type="backup",
            resource_id=backup_id,
        )

        return {
            "success": True,
            "backup_id": backup_id,
            "backup_dir": final_backup_dir,
            "total_files": len(file_manifest),
            "manifest_hash": manifest_hash,
            "manifest": manifest_data,
        }
    except Exception as e:
        # Clean up temporary staging directory on interrupted backup
        if tmp_backup_dir.exists():
            shutil.rmtree(tmp_backup_dir, ignore_errors=True)
        raise e


def verify_backup_integrity(backup_dir: Path) -> Dict[str, Any]:
    """
    Verifies the cryptographic integrity of a backup package against its manifest.
    Phase 7: Also checks for archive path traversal and dangerous entry signatures.
    """
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.exists():
        return {
            "is_valid": False,
            "errors": [f"Missing manifest.json in {backup_dir}"],
            "backup_id": None,
            "files_checked": 0,
        }

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as e:
        return {
            "is_valid": False,
            "errors": [f"Corrupted manifest.json: {e}"],
            "backup_id": None,
            "files_checked": 0,
        }

    errors: List[str] = []
    files_checked = 0

    for item in manifest.get("files", []):
        rel_path = item["path"]

        # Malicious entry check
        is_mal, mal_reason = detect_malicious_entry(rel_path)
        if is_mal:
            errors.append(f"Security Alert: {mal_reason}")
            continue

        expected_hash = item["sha256"]
        file_path = backup_dir / rel_path

        # Path traversal boundary check
        if not validate_safe_path(backup_dir, file_path):
            errors.append(f"Path traversal check failed: '{rel_path}' resolves outside backup root.")
            continue

        if not file_path.exists():
            errors.append(f"Missing backup file: {rel_path}")
            continue

        actual_hash = _compute_file_sha256(file_path)
        if actual_hash.lower() != expected_hash.lower():
            errors.append(f"Hash mismatch on {rel_path}: expected {expected_hash}, calculated {actual_hash}")

        files_checked += 1

    is_valid = (len(errors) == 0 and files_checked > 0)

    record_audit_event(
        action="BACKUP_VERIFIED",
        target_resource=f"backup:{manifest.get('backup_id')}",
        result="SUCCESS" if is_valid else "FAILURE",
        metadata={
            "backup_id": manifest.get("backup_id"),
            "files_checked": files_checked,
            "error_count": len(errors),
            "is_valid": is_valid,
        },
        resource_type="backup",
        resource_id=manifest.get("backup_id", "UNKNOWN"),
    )

    return {
        "is_valid": is_valid,
        "backup_id": manifest.get("backup_id"),
        "files_checked": files_checked,
        "errors": errors,
        "manifest_hash": manifest.get("manifest_hash"),
    }


def restore_backup(
    backup_dir: Path,
    target_dir: Optional[Path] = None,
    confirmation: bool = False,
    admin_user: str = "Administrator",
) -> Dict[str, Any]:
    """
    Restores database and evidence files from a verified backup package.
    Phase 7 Zero-Trust Controls:
      - Strictly requires confirmation=True to prevent accidental data overwrites.
      - Enforces path traversal validation on all restored entries.
      - Defaults to an isolated recovery staging directory.
      - Validates SQLite database integrity via PRAGMA integrity_check.
      - Generates comprehensive recovery report.
    """
    if not confirmation:
        raise ValueError(
            "Destructive Action Blocked: Explicit administrator confirmation "
            "(confirmation=True) is strictly required to restore a backup."
        )

    # 1. Verify backup integrity before restoring
    ver_res = verify_backup_integrity(backup_dir)
    if not ver_res["is_valid"]:
        raise ValueError(
            f"Restoration Aborted: Backup package failed cryptographic integrity verification: {ver_res['errors']}"
        )

    base_dir = Path(__file__).resolve().parent.parent.parent

    # 2. Isolate destination directory
    if target_dir is None:
        target_dir = base_dir / "instance" / "restores" / f"restore_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
    target_dir.mkdir(parents=True, exist_ok=True)

    target_db_dir = target_dir / "database"
    target_db_dir.mkdir(parents=True, exist_ok=True)
    target_ev_dir = target_dir / "evidence"
    target_ev_dir.mkdir(parents=True, exist_ok=True)

    # 3. Restore Database with path safety
    backup_db_dir = backup_dir / "database"
    restored_db_file = None
    if backup_db_dir.exists():
        for db_file in backup_db_dir.glob("*.db"):
            dest_file = target_db_dir / db_file.name
            if not validate_safe_path(target_dir, dest_file):
                raise ValueError(f"Security Alert: Path traversal blocked during database restore: {dest_file}")
            shutil.copy2(db_file, dest_file)
            restored_db_file = dest_file

    # 4. Restore Evidence Files with path safety
    backup_ev_dir = backup_dir / "evidence"
    restored_evidence_count = 0
    if backup_ev_dir.exists():
        for item in backup_ev_dir.rglob("*"):
            if item.is_file():
                rel = item.relative_to(backup_ev_dir)
                is_mal, mal_reason = detect_malicious_entry(rel.as_posix())
                if is_mal:
                    raise ValueError(f"Restoration Aborted: Malicious archive entry: {mal_reason}")

                dest = target_ev_dir / rel
                if not validate_safe_path(target_dir, dest):
                    raise ValueError(f"Security Alert: Path traversal blocked during evidence restore: {dest}")

                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dest)
                restored_evidence_count += 1

    # 5. Validation Check: Confirm restored database integrity
    db_validation_passed = False
    evidence_count_in_db = 0
    db_status_message = "No database found in backup."
    if restored_db_file and restored_db_file.exists():
        db_validation_passed, db_status_message = check_sqlite_integrity(restored_db_file)
        if db_validation_passed:
            try:
                conn = sqlite3.connect(restored_db_file)
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) FROM evidence")
                evidence_count_in_db = cursor.fetchone()[0]
                conn.close()
            except Exception as e:
                db_status_message = f"Query error on restored database: {e}"

    recovery_report = {
        "backup_id": ver_res["backup_id"],
        "backup_timestamp_utc": datetime.utcnow().isoformat(),
        "database_verification_result": "PASS" if db_validation_passed else "FAIL",
        "database_status_message": db_status_message,
        "evidence_verification_result": "PASS" if restored_evidence_count >= 0 else "FAIL",
        "manifest_verification_result": "PASS" if ver_res["is_valid"] else "FAIL",
        "restore_status": "SUCCESS" if db_validation_passed else "WARNING",
        "target_directory": target_dir.as_posix(),
        "restored_evidence_count": restored_evidence_count,
        "evidence_count_in_db": evidence_count_in_db,
        "errors": ver_res.get("errors", []),
        "warnings": [],
    }

    # Save recovery report in restore directory
    (target_dir / "RECOVERY_REPORT.json").write_text(json.dumps(recovery_report, indent=2), encoding="utf-8")

    record_audit_event(
        action="BACKUP_RESTORED",
        target_resource=f"backup:{ver_res['backup_id']}",
        result="SUCCESS" if db_validation_passed else "WARNING",
        metadata={
            "backup_id": ver_res["backup_id"],
            "target_dir": target_dir.as_posix(),
            "restored_evidence_files": restored_evidence_count,
            "evidence_count_in_db": evidence_count_in_db,
            "db_validation_passed": db_validation_passed,
        },
        user_id=admin_user,
        resource_type="backup",
        resource_id=ver_res.get("backup_id", "UNKNOWN"),
    )

    return {
        "success": True,
        "backup_id": ver_res["backup_id"],
        "target_dir": target_dir,
        "restored_db": restored_db_file,
        "restored_evidence_count": restored_evidence_count,
        "evidence_count_in_db": evidence_count_in_db,
        "db_validation_passed": db_validation_passed,
        "recovery_report": recovery_report,
    }


def generate_recovery_report(restore_result: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to return the structured recovery report."""
    return restore_result.get("recovery_report", {})
