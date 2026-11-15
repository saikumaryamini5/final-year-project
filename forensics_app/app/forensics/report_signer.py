"""
app/forensics/report_signer.py - Cryptographic Report Signing & Multi-Layer Authentication
==========================================================================================
Phase 6 — Secure Deployment, Investigator Collaboration & Advanced Evidence Authentication
"""
import base64
import hashlib
import json
import os
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from app import db
from app.models.evidence import Evidence
from app.models.user import ExportedReport
from app.blockchain.ledger import CryptoLedger

# ---------------------------------------------------------------------------
# Cryptographic Primitives: RSA PKCS#1 v1.5 with SHA-256
# ---------------------------------------------------------------------------

# ASN.1 DigestInfo prefix for SHA-256 (RFC 8017 / PKCS #1 v2.2)
SHA256_ASN1_PREFIX = b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"


def _is_prime(n: int, k: int = 25) -> bool:
    """Miller-Rabin probabilistic primality test."""
    if n <= 1:
        return False
    if n <= 3:
        return True
    if n % 2 == 0:
        return False
    r, s = 0, n - 1
    while s % 2 == 0:
        r += 1
        s //= 2
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, s, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    """Generate a random probable prime of specified bit length."""
    while True:
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


def generate_rsa_keypair(bits: int = 1024) -> Tuple[Dict[str, int], Dict[str, int]]:
    """
    Generate an RSA key pair.
    Returns (private_key_dict, public_key_dict).
    """
    half_bits = bits // 2
    e = 65537
    while True:
        p = _generate_prime(half_bits)
        q = _generate_prime(half_bits)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if pow(e, -1, phi) is not None:
            d = pow(e, -1, phi)
            break

    private_key = {"n": n, "e": e, "d": d, "bits": bits}
    public_key = {"n": n, "e": e, "bits": bits}
    return private_key, public_key


def save_keypair_to_files(priv_key: dict, pub_key: dict, priv_path: Path, pub_path: Path) -> None:
    """Serialize keypair to PEM/JSON formatted files outside source control."""
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    priv_payload = base64.b64encode(json.dumps(priv_key).encode("utf-8")).decode("ascii")
    pub_payload = base64.b64encode(json.dumps(pub_key).encode("utf-8")).decode("ascii")

    priv_pem = f"-----BEGIN FORENSIC SIGNING PRIVATE KEY-----\n{priv_payload}\n-----END FORENSIC SIGNING PRIVATE KEY-----\n"
    pub_pem = f"-----BEGIN FORENSIC VERIFYING PUBLIC KEY-----\n{pub_payload}\n-----END FORENSIC VERIFYING PUBLIC KEY-----\n"

    priv_path.write_text(priv_pem, encoding="utf-8")
    pub_path.write_text(pub_pem, encoding="utf-8")


def load_private_key_from_file(priv_path: Path) -> dict:
    """Load RSA private key from PEM file."""
    text = priv_path.read_text(encoding="utf-8")
    lines = [line.strip() for line in text.strip().splitlines() if not line.startswith("-----")]
    raw_b64 = "".join(lines)
    payload = base64.b64decode(raw_b64.encode("ascii")).decode("utf-8")
    return json.loads(payload)


def load_public_key_from_file(pub_path: Path) -> dict:
    """Load RSA public key from PEM file."""
    text = pub_path.read_text(encoding="utf-8")
    lines = [line.strip() for line in text.strip().splitlines() if not line.startswith("-----")]
    raw_b64 = "".join(lines)
    payload = base64.b64decode(raw_b64.encode("ascii")).decode("utf-8")
    return json.loads(payload)


def compute_public_key_fingerprint(pub_key: dict) -> str:
    """
    Computes a deterministic SHA-256 fingerprint for an RSA public key.
    Enables public-key pinning and trusted key verification.
    """
    payload = {
        "n": str(pub_key.get("n", "")),
        "e": pub_key.get("e", 65537),
        "bits": pub_key.get("bits", 1024),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def check_key_file_permissions(key_path: Path) -> Dict[str, Any]:
    """
    Inspects filesystem permissions of private key files.
    Flags overly permissive file modes (e.g. world-readable on POSIX or insecure attributes).
    """
    if not key_path.exists():
        return {"exists": False, "is_secure": False, "warning": "Key file does not exist."}

    try:
        st = key_path.stat()
        mode = oct(st.st_mode)[-3:]
        # On POSIX systems, private keys must be 0600 (read/write only by owner)
        if os.name != "nt":
            if st.st_mode & 0o077 != 0:
                return {
                    "exists": True,
                    "is_secure": False,
                    "mode": mode,
                    "warning": f"Private key file '{key_path.name}' has permissive mode {mode}. Expected 0600."
                }
        return {"exists": True, "is_secure": True, "mode": mode, "warning": None}
    except Exception as e:
        return {"exists": True, "is_secure": False, "warning": str(e)}


def get_trusted_key_registry(key_dir: Optional[Path] = None) -> dict:
    """Retrieve or initialize the trusted key registry from instance/keys/trusted_keys.json."""
    if key_dir is None:
        key_dir = Path(__file__).resolve().parent.parent.parent / "instance" / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    registry_file = key_dir / "trusted_keys.json"

    if registry_file.exists():
        try:
            return json.loads(registry_file.read_text(encoding="utf-8"))
        except Exception:
            pass

    # Initialize new registry
    initial = {
        "version": "7.0.0",
        "active_key_id": "KEY-2026-PRIMARY",
        "keys": {},
    }
    return initial


def save_trusted_key_registry(registry: dict, key_dir: Optional[Path] = None) -> None:
    """Persist the trusted key registry securely."""
    if key_dir is None:
        key_dir = Path(__file__).resolve().parent.parent.parent / "instance" / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    registry_file = key_dir / "trusted_keys.json"
    registry_file.write_text(json.dumps(registry, indent=2), encoding="utf-8")


def ensure_keypair_exists(key_dir: Optional[Path] = None) -> Tuple[Path, Path]:
    """
    Ensure the signing keypair exists in instance/keys/ outside source control.
    Generates a new keypair and registers it in trusted_keys.json if absent.
    """
    if key_dir is None:
        key_dir = Path(__file__).resolve().parent.parent.parent / "instance" / "keys"

    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "report_signing_key.pem"
    pub_path = key_dir / "report_verifying_key.pem"

    registry = get_trusted_key_registry(key_dir)

    if not priv_path.exists() or not pub_path.exists():
        priv, pub = generate_rsa_keypair(bits=1024)
        save_keypair_to_files(priv, pub, priv_path, pub_path)

        # Register key
        key_id = "KEY-2026-PRIMARY"
        fingerprint = compute_public_key_fingerprint(pub)
        registry["active_key_id"] = key_id
        registry["keys"][key_id] = {
            "key_id": key_id,
            "algorithm": "RSA-PKCS1v1.5-SHA256",
            "bits": 1024,
            "created_at": datetime.utcnow().isoformat(),
            "status": "ACTIVE",
            "fingerprint": fingerprint,
            "revoked_at": None,
            "revocation_reason": None,
        }
        save_trusted_key_registry(registry, key_dir)

    return priv_path, pub_path


def rotate_signing_key(
    key_dir: Optional[Path] = None,
    new_key_id: Optional[str] = None,
    bits: int = 1024,
    reason: str = "Scheduled cryptographic rotation",
) -> Dict[str, Any]:
    """
    Rotate signing keys securely:
      - Generates fresh RSA keypair
      - Marks existing active key as ROTATED
      - Designates new key as ACTIVE
      - Preserves previous public keys in registry to allow verification of older reports
    """
    if key_dir is None:
        key_dir = Path(__file__).resolve().parent.parent.parent / "instance" / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)

    registry = get_trusted_key_registry(key_dir)
    old_active_id = registry.get("active_key_id")

    if new_key_id is None:
        new_key_id = f"KEY-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"

    # Generate new keypair
    priv, pub = generate_rsa_keypair(bits=bits)
    priv_path = key_dir / f"report_signing_key_{new_key_id}.pem"
    pub_path = key_dir / f"report_verifying_key_{new_key_id}.pem"
    save_keypair_to_files(priv, pub, priv_path, pub_path)

    # Also update the default report_signing_key.pem and report_verifying_key.pem symlinks/files
    save_keypair_to_files(priv, pub, key_dir / "report_signing_key.pem", key_dir / "report_verifying_key.pem")

    # Mark old key ROTATED
    if old_active_id and old_active_id in registry.get("keys", {}):
        if registry["keys"][old_active_id]["status"] == "ACTIVE":
            registry["keys"][old_active_id]["status"] = "ROTATED"
            registry["keys"][old_active_id]["rotated_at"] = datetime.utcnow().isoformat()

    # Register new key as ACTIVE
    fingerprint = compute_public_key_fingerprint(pub)
    registry["active_key_id"] = new_key_id
    registry["keys"][new_key_id] = {
        "key_id": new_key_id,
        "algorithm": "RSA-PKCS1v1.5-SHA256",
        "bits": bits,
        "created_at": datetime.utcnow().isoformat(),
        "status": "ACTIVE",
        "fingerprint": fingerprint,
        "rotation_reason": reason,
        "revoked_at": None,
        "revocation_reason": None,
    }
    save_trusted_key_registry(registry, key_dir)

    return {
        "success": True,
        "new_key_id": new_key_id,
        "previous_key_id": old_active_id,
        "fingerprint": fingerprint,
        "status": "ACTIVE",
        "rotated_at": datetime.utcnow().isoformat(),
    }


def revoke_signing_key(key_id: str, reason: str, key_dir: Optional[Path] = None) -> bool:
    """
    Revokes an investigation signing key in the trusted registry.
    Any subsequent signature verification referencing a revoked key will be flagged as revoked/compromised.
    """
    if key_dir is None:
        key_dir = Path(__file__).resolve().parent.parent.parent / "instance" / "keys"
    registry = get_trusted_key_registry(key_dir)

    if key_id not in registry.get("keys", {}):
        return False

    registry["keys"][key_id]["status"] = "REVOKED"
    registry["keys"][key_id]["revoked_at"] = datetime.utcnow().isoformat()
    registry["keys"][key_id]["revocation_reason"] = reason

    save_trusted_key_registry(registry, key_dir)
    return True


# ---------------------------------------------------------------------------
# Signing & Verification Algorithms
# ---------------------------------------------------------------------------

def sign_data(data: bytes, priv_key: dict) -> str:
    """
    Compute RSA PKCS#1 v1.5 signature over SHA-256 digest of data bytes.
    Returns signature as lowercase hex string.
    """
    digest = hashlib.sha256(data).digest()
    asn1_digest = SHA256_ASN1_PREFIX + digest

    k = (priv_key["bits"] + 7) // 8
    pad_len = k - len(asn1_digest) - 3
    if pad_len < 8:
        raise ValueError("RSA key size is too small for PKCS#1 v1.5 SHA-256")

    em = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + asn1_digest
    m_int = int.from_bytes(em, "big")
    sig_int = pow(m_int, priv_key["d"], priv_key["n"])
    sig_bytes = sig_int.to_bytes(k, "big")
    return sig_bytes.hex()


def verify_signature(data: bytes, signature_hex: str, pub_key: dict) -> bool:
    """
    Verify RSA PKCS#1 v1.5 signature against SHA-256 digest of data bytes.
    """
    try:
        sig_bytes = bytes.fromhex(signature_hex)
        k = (pub_key["bits"] + 7) // 8
        if len(sig_bytes) != k:
            return False

        sig_int = int.from_bytes(sig_bytes, "big")
        recovered_int = pow(sig_int, pub_key["e"], pub_key["n"])
        recovered_em = recovered_int.to_bytes(k, "big")

        digest = hashlib.sha256(data).digest()
        asn1_digest = SHA256_ASN1_PREFIX + digest
        pad_len = k - len(asn1_digest) - 3
        expected_em = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + asn1_digest

        return secrets.compare_digest(recovered_em, expected_em)
    except Exception:
        return False


def sign_report(
    report_bytes: bytes,
    priv_path: Optional[Path] = None,
    key_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    High-level function to sign PDF report bytes with zero-trust key lifecycle metadata.
    Returns dictionary with sha256_hash, signature, key ID, and public-key fingerprint.
    """
    if priv_path is None or not priv_path.exists():
        priv_path, pub_path = ensure_keypair_exists()
    else:
        pub_path = priv_path.parent / "report_verifying_key.pem"

    key_dir = priv_path.parent
    registry = get_trusted_key_registry(key_dir)
    active_key_id = key_id or registry.get("active_key_id", "KEY-2026-PRIMARY")

    priv_key = load_private_key_from_file(priv_path)
    report_hash = hashlib.sha256(report_bytes).hexdigest()
    sig_hex = sign_data(report_bytes, priv_key)

    fingerprint = ""
    if pub_path.exists():
        try:
            pub_k = load_public_key_from_file(pub_path)
            fingerprint = compute_public_key_fingerprint(pub_k)
        except Exception:
            pass

    return {
        "report_hash": report_hash,
        "signature": sig_hex,
        "algorithm": "RSA-PKCS1v1.5-SHA256",
        "key_bits": priv_key.get("bits", 1024),
        "signed_at": datetime.utcnow().isoformat(),
        "signing_key_id": active_key_id,
        "public_key_fingerprint": fingerprint,
    }


# ---------------------------------------------------------------------------
# Multi-Layer Report Verification Function (Phase 7: 6-Stage Zero-Trust Engine)
# ---------------------------------------------------------------------------

def verify_exported_report(
    report_id: str,
    file_bytes: Optional[bytes] = None,
    pub_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Performs full 6-stage zero-trust verification of an exported forensic report:
      1. Report file integrity (re-reads bytes, checks non-empty).
      2. Report SHA-256 hash match against registered record digest.
      3. Digital signature verification (using RSA public key).
      4. Signing key identity, trust status, and revocation verification in trusted key registry.
      5. Referenced evidence SHA-256 verification against current database state.
      6. Associated blockchain custody ledger integrity verification.

    DOES NOT modify the report during verification.
    """
    rep_record = ExportedReport.query.filter_by(report_id=report_id).first()
    if not rep_record:
        return {
            "success": False,
            "error": f"Report ID '{report_id}' not found in registry.",
            "overall_status": "NOT_FOUND",
        }

    # 1. Read report file bytes
    if file_bytes is None:
        p = Path(rep_record.file_path)
        if not p.exists():
            return {
                "success": False,
                "error": f"Report file missing at path: {rep_record.file_path}",
                "overall_status": "MISSING_FILE",
            }
        file_bytes = p.read_bytes()

    file_integrity = len(file_bytes) > 0 and len(file_bytes) == rep_record.file_size

    # 2. Recompute and check report SHA-256 hash
    actual_hash = hashlib.sha256(file_bytes).hexdigest()
    hash_match = (actual_hash.lower() == rep_record.sha256_hash.lower())

    # Resolve key directory and trusted key registry
    if pub_path is None or not pub_path.exists():
        _, pub_path = ensure_keypair_exists()
    key_dir = pub_path.parent if pub_path else None
    registry = get_trusted_key_registry(key_dir)

    # 3. Verify digital signature
    signature_status = "UNSIGNED"
    signature_valid = False
    if rep_record.is_signed and rep_record.signature:
        try:
            pub_key = load_public_key_from_file(pub_path)
            signature_valid = verify_signature(file_bytes, rep_record.signature, pub_key)
            signature_status = "VALID" if signature_valid else "INVALID"
        except Exception as e:
            signature_status = f"ERROR: {str(e)}"
            signature_valid = False

    # 4. Phase 7: Signing key trust & revocation status
    key_trust_status = "TRUSTED"
    key_revocation_details = None
    target_key_id = rep_record.signing_key_id or registry.get("active_key_id")

    if target_key_id and target_key_id in registry.get("keys", {}):
        key_entry = registry["keys"][target_key_id]
        if key_entry.get("status") == "REVOKED":
            key_trust_status = "REVOKED"
            key_revocation_details = {
                "revoked_at": key_entry.get("revoked_at"),
                "reason": key_entry.get("revocation_reason"),
            }
            signature_valid = False
            signature_status = "REVOKED_KEY"
        elif key_entry.get("status") == "ROTATED":
            key_trust_status = "ROTATED_VALID"
        else:
            key_trust_status = "ACTIVE"
    else:
        key_trust_status = "UNREGISTERED"

    # 5. Check referenced evidence hashes
    ref_hashes = rep_record.get_evidence_hashes()
    evidence_checks = []
    all_evidence_intact = True
    for item in ref_hashes:
        eid = item.get("evidence_id")
        rec_hash = item.get("sha256")
        ev_obj = Evidence.query.filter_by(evidence_id=eid).first()
        if not ev_obj:
            evidence_checks.append({
                "evidence_id": eid,
                "status": "NOT_FOUND",
                "intact": False,
            })
            all_evidence_intact = False
        else:
            intact = (ev_obj.sha256_hash.lower() == rec_hash.lower())
            if not intact:
                all_evidence_intact = False
            evidence_checks.append({
                "evidence_id": eid,
                "recorded_hash": rec_hash,
                "current_hash": ev_obj.sha256_hash,
                "status": "VERIFIED" if intact else "HASH_MISMATCH",
                "intact": intact,
            })

    # 6. Check associated blockchain records
    ledger_res = CryptoLedger.verify_ledger()
    blockchain_valid = ledger_res.is_valid

    # Overall Status determination
    if key_trust_status == "REVOKED":
        overall_status = "REVOKED_SIGNATURE"
    elif not file_integrity or not hash_match or (rep_record.is_signed and not signature_valid):
        overall_status = "TAMPERED"
    elif not all_evidence_intact or not blockchain_valid:
        overall_status = "WARNING"
    elif rep_record.is_signed and signature_valid:
        overall_status = "AUTHENTICATED"
    else:
        overall_status = "UNAUTHENTICATED_UNSIGNED"

    return {
        "success": True,
        "report_id": rep_record.report_id,
        "case_id": rep_record.case_id,
        "filename": rep_record.filename,
        "file_integrity": file_integrity,
        "hash_match": hash_match,
        "recorded_hash": rep_record.sha256_hash,
        "calculated_hash": actual_hash,
        "is_signed": rep_record.is_signed,
        "signature_valid": signature_valid,
        "signature_status": signature_status,
        "signer_identity": rep_record.signer_identity,
        "signing_key_id": target_key_id,
        "key_trust_status": key_trust_status,
        "key_revocation_details": key_revocation_details,
        "evidence_checks": evidence_checks,
        "evidence_all_intact": all_evidence_intact,
        "blockchain_valid": blockchain_valid,
        "overall_status": overall_status,
        "verified_at": datetime.utcnow().isoformat(),
        "disclaimer": (
            "Cryptographic verification confirms that this report file has not been altered since generation "
            "and bears an intact digital signature from an authorized investigation key. "
            "This verification does NOT guarantee or claim judicial admissibility, absolute veracity, "
            "or guaranteed authenticity of external third-party source data."
        ),
    }
