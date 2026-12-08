"""Cryptographic hashing and filename sanitization utilities."""

import hashlib
import os
import re
import uuid

EICAR_TEST_STRING = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
EICAR_SHA256 = hashlib.sha256(EICAR_TEST_STRING).hexdigest()

SAMPLE_SAFE_CONTENT = b"Security Warden Sample Safe Configuration v1.0\n"
SAMPLE_SAFE_SHA256 = hashlib.sha256(SAMPLE_SAFE_CONTENT).hexdigest()

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def compute_sha256(data: bytes) -> str:
    """Compute the lowercase 64-character SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sanitize_filename(filename: str | None) -> str:
    """Strip directory paths and unsafe characters from an uploaded filename."""
    if not filename:
        return "unnamed_transfer.bin"
    # Strip Windows and POSIX path separators before taking basename
    normalized = filename.replace("\\", "/")
    base = os.path.basename(normalized).strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    if not cleaned:
        return "unnamed_transfer.bin"
    return cleaned[:180]


def generate_storage_name(sanitized_filename: str) -> str:
    """Generate a randomized storage filename with no user-controlled path components."""
    _, ext = os.path.splitext(sanitized_filename)
    safe_ext = re.sub(r"[^A-Za-z0-9.]", "", ext)[:12]
    return f"{uuid.uuid4().hex}{safe_ext}.quarantine"
