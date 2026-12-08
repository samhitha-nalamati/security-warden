"""Audit logging and client IP resolution helpers."""

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any

from fastapi import Request


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


def get_trusted_proxies() -> set[str]:
    """Return configured trusted proxy IPs from TRUSTED_PROXIES env var."""
    raw = os.getenv("TRUSTED_PROXIES", "127.0.0.1,::1")
    return {item.strip() for item in raw.split(",") if item.strip()}


def get_client_ip(request: Request) -> str:
    """Resolve client IP safely, honoring X-Forwarded-For only from trusted proxies."""
    peer_ip = request.client.host if request.client and request.client.host else "127.0.0.1"
    trusted = get_trusted_proxies()
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for and peer_ip in trusted:
        # Take the left-most non-empty IP in the forwarded chain
        first_ip = forwarded_for.split(",")[0].strip()
        if first_ip:
            return first_ip[:64]
    return peer_ip[:64]


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    actor_user_id: int | None,
    actor_email: str,
    actor_role: str,
    summary: str,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> None:
    """Insert an immutable audit event row using the active database connection."""
    conn.execute(
        """
        INSERT INTO audit_events (
            event_type, actor_user_id, actor_email, actor_role,
            target_type, target_id, summary, details_json, ip_address, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_type,
            actor_user_id,
            actor_email,
            actor_role,
            target_type,
            target_id,
            summary,
            json.dumps(details or {}),
            ip_address,
            utc_now_iso(),
        ),
    )


def record_login_attempt(
    conn: sqlite3.Connection,
    *,
    user_id: int | None,
    user_email: str,
    role: str | None,
    ip_address: str,
    user_agent: str,
    status: str,
) -> None:
    """Record a successful or failed authentication attempt without secrets."""
    conn.execute(
        """
        INSERT INTO login_logs (
            user_id, user_email, role, timestamp, ip_address, user_agent, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            user_email,
            role or "UNKNOWN",
            utc_now_iso(),
            ip_address[:64],
            (user_agent or "Unknown")[:256],
            status,
        ),
    )


def record_narration(
    conn: sqlite3.Connection,
    *,
    case_id: str,
    stage: str,
    message: str,
    level: str = "INFO",
    metadata: dict[str, Any] | None = None,
) -> None:
    """Record an Agentic AI pipeline narration log entry."""
    conn.execute(
        """
        INSERT INTO agent_narration_logs (
            case_id, stage, message, level, metadata_json, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            stage,
            message,
            level,
            json.dumps(metadata or {}),
            utc_now_iso(),
        ),
    )
