"""Firewall blocking service and secure quarantine/delivery file operations."""

import os
import sqlite3
from typing import Any

from backend.database import get_delivery_dir, get_quarantine_dir
from backend.utils.audit import record_audit_event, utc_now_iso


def is_ip_blocked(conn: sqlite3.Connection, ip_address: str) -> dict[str, Any] | None:
    """Return active block record if ip_address is currently blocked in the gateway firewall."""
    row = conn.execute(
        """
        SELECT id, ip_address, case_id, threat_reason, approved_by_email, blocked_at
        FROM blocked_ips
        WHERE ip_address = ? AND is_active = 1
        ORDER BY id DESC
        LIMIT 1
        """,
        (ip_address.strip(),),
    ).fetchone()
    return dict(row) if row else None


def block_source_ip(
    conn: sqlite3.Connection,
    *,
    ip_address: str,
    case_id: str | None,
    threat_reason: str,
    approved_by_user_id: int,
    approved_by_email: str,
    actor_role: str,
    client_ip: str | None = None,
) -> dict[str, Any]:
    """Activate a firewall block for ip_address and record an audit event."""
    clean_ip = ip_address.strip()[:64]
    existing = is_ip_blocked(conn, clean_ip)
    now = utc_now_iso()

    if existing:
        return existing

    cursor = conn.execute(
        """
        INSERT INTO blocked_ips (
            ip_address, case_id, threat_reason, approved_by_user_id,
            approved_by_email, blocked_at, is_active
        ) VALUES (?, ?, ?, ?, ?, ?, 1)
        """,
        (
            clean_ip,
            case_id,
            threat_reason[:500],
            approved_by_user_id,
            approved_by_email,
            now,
        ),
    )
    record_audit_event(
        conn,
        event_type="FIREWALL_IP_BLOCKED",
        actor_user_id=approved_by_user_id,
        actor_email=approved_by_email,
        actor_role=actor_role,
        target_type="IP_ADDRESS",
        target_id=clean_ip,
        summary=f"Blocked source IP {clean_ip} (Case: {case_id or 'MANUAL'})",
        details={"case_id": case_id, "threat_reason": threat_reason},
        ip_address=client_ip,
    )
    return {
        "id": cursor.lastrowid,
        "ip_address": clean_ip,
        "case_id": case_id,
        "threat_reason": threat_reason,
        "approved_by_email": approved_by_email,
        "blocked_at": now,
    }


def unblock_source_ip(
    conn: sqlite3.Connection,
    *,
    ip_address: str,
    admin_user_id: int,
    admin_email: str,
    client_ip: str | None = None,
) -> bool:
    """Soft-unblock an active firewall IP block, preserving full historical audit rows."""
    clean_ip = ip_address.strip()[:64]
    active = is_ip_blocked(conn, clean_ip)
    if not active:
        return False

    now = utc_now_iso()
    conn.execute(
        """
        UPDATE blocked_ips
        SET is_active = 0, unblocked_at = ?, unblocked_by_user_id = ?, unblocked_by_email = ?
        WHERE ip_address = ? AND is_active = 1
        """,
        (now, admin_user_id, admin_email, clean_ip),
    )
    record_audit_event(
        conn,
        event_type="FIREWALL_IP_UNBLOCKED",
        actor_user_id=admin_user_id,
        actor_email=admin_email,
        actor_role="ADMIN",
        target_type="IP_ADDRESS",
        target_id=clean_ip,
        summary=f"Admin {admin_email} unblocked IP {clean_ip} (historical record preserved)",
        details={"previous_case_id": active.get("case_id"), "unblocked_at": now},
        ip_address=client_ip,
    )
    return True


def _safe_join(base_dir: str, filename: str) -> str:
    """Join filename under base_dir and guarantee no path traversal escapes base_dir."""
    base_abs = os.path.abspath(base_dir)
    target_abs = os.path.abspath(os.path.join(base_abs, os.path.basename(filename)))
    if not target_abs.startswith(base_abs + os.sep):
        raise ValueError("Invalid storage path traversal attempt.")
    return target_abs


def write_quarantine_file(storage_name: str, data: bytes) -> str:
    """Write intercepted payload bytes to secure quarantine storage outside web root."""
    path = _safe_join(get_quarantine_dir(), storage_name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def write_delivery_file(case_id: str, sanitized_filename: str, data: bytes) -> str:
    """Write verified safe bytes to the authorized destination directory."""
    safe_dest_name = f"{case_id}_{os.path.basename(sanitized_filename)}"
    path = _safe_join(get_delivery_dir(), safe_dest_name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def purge_quarantined_file(storage_name: str | None) -> bool:
    """Delete a quarantined payload from disk when an analyst approves threat purge."""
    if not storage_name:
        return False
    try:
        path = _safe_join(get_quarantine_dir(), storage_name)
        if os.path.exists(path):
            os.remove(path)
            return True
    except OSError:
        return False
    return False


def release_quarantined_to_delivery(
    storage_name: str | None,
    case_id: str,
    sanitized_filename: str,
) -> str | None:
    """Move a quarantined file to authorized destination delivery upon analyst rejection."""
    if not storage_name:
        return None
    q_path = _safe_join(get_quarantine_dir(), storage_name)
    safe_dest_name = f"{case_id}_{os.path.basename(sanitized_filename)}"
    d_path = _safe_join(get_delivery_dir(), safe_dest_name)
    if os.path.exists(q_path):
        with open(q_path, "rb") as src_f:
            payload = src_f.read()
        with open(d_path, "wb") as dst_f:
            dst_f.write(payload)
        os.remove(q_path)
        return d_path
    return None
