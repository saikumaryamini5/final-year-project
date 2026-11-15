"""
app/utils/file_utils.py - File Handling Utilities
Safe file upload, hash computation, and evidence ID generation.
"""
import hashlib
import os
import uuid
from datetime import datetime
from pathlib import Path
from werkzeug.utils import secure_filename


def compute_sha256(file_path: str) -> str:
    """
    Compute the SHA-256 hash of a file on disk.

    Args:
        file_path: Absolute path to the file.

    Returns:
        Lowercase hex-encoded SHA-256 hash string.
    """
    sha256 = hashlib.sha256()
    # Read in 64 KB chunks to avoid loading large files into memory
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def compute_sha256_stream(file_stream) -> str:
    """
    Compute SHA-256 hash from an open file stream (before saving to disk).

    Args:
        file_stream: A file-like object with a read() method.

    Returns:
        Lowercase hex-encoded SHA-256 hash string.
    """
    sha256 = hashlib.sha256()
    file_stream.seek(0)
    for chunk in iter(lambda: file_stream.read(65536), b""):
        sha256.update(chunk)
    file_stream.seek(0)  # Reset stream position after hashing
    return sha256.hexdigest()


def allowed_file(filename: str, allowed_extensions: set) -> bool:
    """
    Check whether a filename has a permitted extension.

    Args:
        filename: Original filename from the upload.
        allowed_extensions: Set of allowed lowercase extension strings.

    Returns:
        True if the file extension is allowed, False otherwise.
    """
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in allowed_extensions


def generate_evidence_id() -> str:
    """
    Generate a unique evidence ID in the format EVD-YYYY-XXXXXXXX.

    Returns:
        Unique evidence identifier string.
    """
    year = datetime.utcnow().year
    unique_part = uuid.uuid4().hex[:8].upper()
    return f"EVD-{year}-{unique_part}"


def safe_save_file(file_obj, upload_folder: Path, original_filename: str) -> tuple[str, str]:
    """
    Safely save an uploaded file to the upload directory.

    - Sanitizes the filename with Werkzeug's secure_filename.
    - Prepends a UUID to avoid filename collisions.
    - Never executes the file.

    Args:
        file_obj: Werkzeug FileStorage object from the upload form.
        upload_folder: Pathlib Path to the uploads directory.
        original_filename: The user-supplied filename.

    Returns:
        Tuple of (safe_filename, full_storage_path_str)
    """
    safe_name = secure_filename(original_filename)
    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    dest = upload_folder / unique_name
    file_obj.save(str(dest))
    return unique_name, str(dest)


def format_bytes(size_bytes: int) -> str:
    """
    Convert a byte count into a human-readable string.

    Args:
        size_bytes: File size in bytes.

    Returns:
        Formatted string such as '2.4 MB'.
    """
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.1f} PB"
