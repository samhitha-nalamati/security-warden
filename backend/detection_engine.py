"""Autonomous multi-stage static & behavioral heuristic detection engine (no execution)."""

from datetime import datetime, timedelta, timezone
import os
import re
import sqlite3
from typing import Any

from backend.utils.entropy import calculate_shannon_entropy

# Explicitly disallowed raw disk/kernel formats rejected at Stage 1 ingestion
DENYLIST_EXTENSIONS = {".iso", ".img", ".vmdk", ".vhd", ".sys", ".drv"}

# High-risk executable/script extensions (accepted for inspection, flagged as static indicator)
HIGH_RISK_EXTENSIONS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".hta", ".jar"}

MAGIC_SIGNATURES: list[tuple[str, bytes, set[str]]] = [
    ("PE_EXECUTABLE_MZ", b"MZ", {".exe", ".dll", ".scr", ".sys", ".cpl"}),
    ("ELF_EXECUTABLE", b"\x7fELF", {".elf", ".so", ".bin", ".out", ""}),
    ("PDF_DOCUMENT", b"%PDF", {".pdf"}),
    ("ZIP_OR_OOXML", b"PK\x03\x04", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".docm", ".xlsm"}),
    ("OLE2_OFFICE_LEGACY", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
    ("PNG_IMAGE", b"\x89PNG\r\n\x1a\n", {".png"}),
    ("JPEG_IMAGE", b"\xff\xd8\xff", {".jpg", ".jpeg"}),
    ("GZIP_ARCHIVE", b"\x1f\x8b", {".gz", ".tgz"}),
]

STATIC_CODE_PATTERNS: list[tuple[str, re.Pattern[bytes], int]] = [
    ("os_system_call", re.compile(rb"\bos\.system\s*\(", re.IGNORECASE), 25),
    ("subprocess_exec", re.compile(rb"\bsubprocess\.(Popen|run|call|check_output)", re.IGNORECASE), 25),
    ("socket_connect", re.compile(rb"\bsocket\.connect\s*\(", re.IGNORECASE), 22),
    ("dynamic_eval", re.compile(rb"\b(eval|exec)\s*\(", re.IGNORECASE), 18),
    ("powershell_encoded", re.compile(rb"powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand)\b", re.IGNORECASE), 35),
    ("powershell_iex", re.compile(rb"\b(Invoke-Expression|IEX\s*\(|DownloadString)\b", re.IGNORECASE), 28),
    ("destructive_rm_rf", re.compile(rb"\brm\s+-rf\s+/", re.IGNORECASE), 30),
    ("cmd_shell_exec", re.compile(rb"\bcmd\.exe\s*/c\b", re.IGNORECASE), 22),
    ("vba_macro_indicator", re.compile(rb"\b(Attribute\s+VB_|AutoOpen|Document_Open|Auto_Open|WScript\.Shell)\b", re.IGNORECASE), 30),
    ("memory_injection_api", re.compile(rb"\b(VirtualAlloc|WriteProcessMemory|CreateRemoteThread)\b", re.IGNORECASE), 32),
]

LONG_BASE64_RE = re.compile(rb"(?:[A-Za-z0-9+/]{80,}={0,2})")

BEHAVIORAL_PATTERNS: list[tuple[str, str, re.Pattern[bytes], int]] = [
    (
        "c2_raw_ip_url",
        "c2_network",
        re.compile(rb"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s\"']*)?", re.IGNORECASE),
        28,
    ),
    (
        "suspicious_c2_endpoint",
        "c2_network",
        re.compile(rb"(?:\.onion\b|discord\.com/api/webhooks|pastebin\.com/raw|ngrok\.io)", re.IGNORECASE),
        28,
    ),
    (
        "registry_persistence",
        "persistence",
        re.compile(rb"(?:CurrentVersion\\Run|schtasks\s+/create|HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion)", re.IGNORECASE),
        30,
    ),
    (
        "cron_persistence",
        "persistence",
        re.compile(rb"(?:/etc/cron|crontab\s+-|@reboot\s+|systemctl\s+enable)", re.IGNORECASE),
        26,
    ),
    (
        "ransomware_encryption_behavior",
        "ransomware",
        re.compile(rb"(?:vssadmin\s+delete\s+shadows|YOUR\s+FILES\s+ARE\s+ENCRYPTED|CryptEncrypt|Fernet\s*\(|bcdedit\s+/set.*recoveryenabled\s+no)", re.IGNORECASE),
        38,
    ),
    (
        "credential_path_access",
        "credential_harvesting",
        re.compile(rb"(?:/etc/passwd|/etc/shadow|\.ssh/id_rsa|\.aws/credentials|Login\s+Data|lsass\.exe|mimikatz)", re.IGNORECASE),
        32,
    ),
    (
        "reverse_shell_pattern",
        "c2_network",
        re.compile(rb"(?:/dev/tcp/|nc\s+-e\s+/bin/(?:ba)?sh|bash\s+-i\s+>&)", re.IGNORECASE),
        38,
    ),
]


def get_max_upload_bytes() -> int:
    try:
        return max(1024, int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024))))
    except ValueError:
        return 10 * 1024 * 1024


def get_burst_threshold() -> int:
    try:
        return max(2, int(os.getenv("BURST_THRESHOLD_PER_MIN", "5")))
    except ValueError:
        return 5


def validate_file_upload(filename: str, data: bytes) -> tuple[bool, str]:
    """Validate file size and extension against configured limits and denylist."""
    if not data:
        return False, "Uploaded file is empty (0 bytes)."
    max_bytes = get_max_upload_bytes()
    if len(data) > max_bytes:
        return False, f"File size ({len(data)} bytes) exceeds limit ({max_bytes} bytes)."
    _, ext = os.path.splitext(filename.lower())
    if ext in DENYLIST_EXTENSIONS:
        return False, f"File extension '{ext}' is explicitly denied by gateway policy."
    return True, ""


def detect_magic_type(data: bytes) -> str | None:
    """Identify true file signature from leading magic bytes."""
    for label, sig, _ in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label
    return None


def run_static_heuristics(filename: str, data: bytes) -> dict[str, Any]:
    """Stage 3: Shannon entropy, magic-byte validation, and static code inspection."""
    entropy = calculate_shannon_entropy(data)
    _, ext = os.path.splitext(filename.lower())
    indicators: list[str] = []
    score = 0

    # A. Shannon entropy (high entropy alone does NOT force a malicious verdict)
    high_entropy = entropy > 7.2
    if high_entropy:
        score += 20
        indicators.append(f"high_shannon_entropy:{entropy:.2f}")

    # B. Magic-byte validation against claimed extension
    detected_magic = detect_magic_type(data)
    magic_mismatch = False
    if detected_magic:
        expected_exts: set[str] = set()
        for label, _, allowed in MAGIC_SIGNATURES:
            if label == detected_magic:
                expected_exts = allowed
                break
        if ext and ext not in expected_exts:
            # Executable disguised as document/text/image is high severity
            if detected_magic in {"PE_EXECUTABLE_MZ", "ELF_EXECUTABLE"}:
                magic_mismatch = True
                score += 45
                indicators.append(f"magic_byte_mismatch:{detected_magic}_disguised_as_{ext}")
            else:
                magic_mismatch = True
                score += 25
                indicators.append(f"magic_byte_mismatch:{detected_magic}_vs_{ext}")
    elif ext == ".pdf" and len(data) > 8 and not data.lstrip().startswith(b"%PDF"):
        magic_mismatch = True
        score += 25
        indicators.append("magic_byte_mismatch:claimed_pdf_missing_pdf_header")

    # Double extension check (e.g. invoice.pdf.exe)
    parts = filename.lower().split(".")
    if len(parts) >= 3 and f".{parts[-1]}" in HIGH_RISK_EXTENSIONS:
        score += 20
        indicators.append(f"double_extension_masquerade:.{parts[-2]}.{parts[-1]}")

    if ext in HIGH_RISK_EXTENSIONS:
        score += 15
        indicators.append(f"high_risk_extension:{ext}")

    # C. Suspicious code & obfuscation inspection (strictly static regex, no execution)
    code_hits: list[str] = []
    sample = data[:1_000_000]  # Bound regex scan to first 1MB for safety
    for name, pattern, weight in STATIC_CODE_PATTERNS:
        if pattern.search(sample):
            score += weight
            code_hits.append(name)
            indicators.append(f"static_indicator:{name}")

    b64_matches = LONG_BASE64_RE.findall(sample)
    if b64_matches:
        score += 18
        code_hits.append("long_base64_blob")
        indicators.append(f"obfuscation:long_base64_blob(count={len(b64_matches)})")

    bounded_score = min(100, score)
    return {
        "static_score": bounded_score,
        "shannon_entropy": entropy,
        "high_entropy_flag": high_entropy,
        "entropy_note": (
            "Entropy exceeds 7.2 (possible packing/encryption). High entropy alone is non-conclusive."
            if high_entropy
            else "Entropy within normal range."
        ),
        "detected_magic": detected_magic or "PLAINTEXT_OR_UNKNOWN",
        "claimed_extension": ext or "(none)",
        "magic_mismatch": magic_mismatch,
        "code_indicators": code_hits,
        "indicators": indicators,
    }


def run_behavioral_heuristics(
    conn: sqlite3.Connection,
    *,
    src_ip: str,
    data: bytes,
    transfer_time: datetime | None = None,
) -> dict[str, Any]:
    """Stage 4: Safe static behavioral emulation + observed transfer metadata anomalies."""
    now = transfer_time or datetime.now(timezone.utc)
    sample = data[:1_000_000]

    inferred_behaviors: list[str] = []
    inferred_categories: set[str] = set()
    inferred_score = 0

    for name, category, pattern, weight in BEHAVIORAL_PATTERNS:
        if pattern.search(sample):
            inferred_score += weight
            inferred_behaviors.append(name)
            inferred_categories.add(category)

    # Observed network transfer metadata from recorded DB events (rolling 60-second window)
    window_start = (now - timedelta(seconds=60)).isoformat()
    recent_count_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM intercepted_files
        WHERE src_ip = ? AND created_at >= ?
        """,
        (src_ip, window_start),
    ).fetchone()
    recent_transfers_1m = int(recent_count_row["cnt"]) if recent_count_row else 0
    burst_threshold = get_burst_threshold()
    # Include current incoming transfer in count check (> 5 files/min means >= 5 prior or > threshold)
    burst_detected = (recent_transfers_1m + 1) > burst_threshold
    off_hours_detected = 0 <= now.hour < 5

    observed_anomalies: list[str] = []
    observed_score = 0
    if burst_detected:
        observed_score += 38
        observed_anomalies.append(
            f"transfer_burst_anomaly:{recent_transfers_1m + 1}_files_in_60s(threshold={burst_threshold})"
        )
    if off_hours_detected:
        observed_score += 20
        observed_anomalies.append(f"off_hours_transfer_window:utc_hour_{now.hour:02d}")

    total_dynamic = min(100, inferred_score + observed_score)
    all_indicators = [f"inferred_behavior:{b}" for b in inferred_behaviors] + [
        f"observed_metadata:{a}" for a in observed_anomalies
    ]

    return {
        "dynamic_score": total_dynamic,
        "inferred_static_behaviors": {
            "score": min(100, inferred_score),
            "behaviors": inferred_behaviors,
            "categories": sorted(inferred_categories),
            "note": "Inferred via static pattern emulation without executing file contents.",
        },
        "observed_transfer_metadata": {
            "score": min(100, observed_score),
            "src_ip": src_ip,
            "transfers_last_60s_including_current": recent_transfers_1m + 1,
            "burst_threshold_per_min": burst_threshold,
            "burst_detected": burst_detected,
            "utc_hour": now.hour,
            "off_hours_window_00_05_utc": off_hours_detected,
            "anomalies": observed_anomalies,
            "note": "Observed directly from gateway transfer telemetry.",
        },
        "indicators": all_indicators,
    }
