"""Admin-only routes: overview analytics, user management, firewall unblock, login audits."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.auth import hash_password, validate_password_strength, verify_password
from backend.database import get_db
from backend.dependencies import require_admin
from backend.firewall import unblock_source_ip
from backend.models import UserRole
from backend.schemas import (
    AdminCreateAnalystRequest,
    AdminDeleteAnalystRequest,
    AdminUnblockIPRequest,
)
from backend.services import get_live_soc_context
from backend.utils.audit import get_client_ip, record_audit_event, utc_now_iso

router = APIRouter(prefix="/api/admin", tags=["Admin"])


@router.get("/stats")
def get_admin_stats(admin_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """Return live DB-backed KPI metrics and chart datasets for the Admin Overview."""
    with get_db() as conn:
        ctx = get_live_soc_context(conn)

        # Time-series aggregation grouped by date (and hour if single-day activity)
        hourly_rows = conn.execute(
            """
            SELECT substr(created_at, 1, 13) || ':00' AS bucket,
                   COUNT(*) AS total_transfers,
                   SUM(CASE WHEN detection_status IN ('SUSPICIOUS', 'MALICIOUS') THEN 1 ELSE 0 END) AS threats_detected
            FROM intercepted_files
            GROUP BY substr(created_at, 1, 13)
            ORDER BY bucket ASC
            LIMIT 48
            """
        ).fetchall()

        traffic_series = [
            {
                "time": r["bucket"],
                "transfers": r["total_transfers"],
                "threats": r["threats_detected"],
            }
            for r in hourly_rows
        ]

        decisions = ctx["decision_counts"]
        mitigation_chart = [
            {"decision": "APPROVED", "count": decisions.get("APPROVED", 0)},
            {"decision": "REJECTED", "count": decisions.get("REJECTED_ALLOWED", 0)},
            {"decision": "POSTPONED", "count": decisions.get("POSTPONED", 0)},
        ]

        sev = ctx["severity_distribution"]
        severity_chart = [
            {"name": "LOW", "value": sev.get("LOW", 0)},
            {"name": "MEDIUM", "value": sev.get("MEDIUM", 0)},
            {"name": "HIGH", "value": sev.get("HIGH", 0)},
            {"name": "CRITICAL", "value": sev.get("CRITICAL", 0)},
        ]

        login_summary_rows = conn.execute(
            """
            SELECT status, COUNT(*) AS cnt
            FROM login_logs
            GROUP BY status
            """
        ).fetchall()
        login_summary = {"SUCCESS": 0, "FAILED": 0}
        for r in login_summary_rows:
            login_summary[r["status"]] = r["cnt"]

        recent_audits = conn.execute(
            """
            SELECT id, event_type, actor_email, actor_role, target_type, target_id, summary, timestamp
            FROM audit_events
            ORDER BY id DESC
            LIMIT 15
            """
        ).fetchall()

    return {
        "generated_at": ctx["generated_at"],
        "requested_by": admin_user["email"],
        "kpis": ctx["summary"],
        "traffic_series": traffic_series,
        "severity_distribution": severity_chart,
        "mitigation_decisions": mitigation_chart,
        "active_blocked_ips": ctx["active_blocked_ips"],
        "login_summary": login_summary,
        "recent_audit_events": [dict(r) for r in recent_audits],
    }


@router.get("/users")
def list_analysts(admin_user: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    """List all registered Security Analysts."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, name, email, role, is_seeded_admin, created_at
            FROM users
            WHERE role = 'SECURITY_ANALYST'
            ORDER BY id DESC
            """
        ).fetchall()
    return {"users": [dict(r) for r in rows]}


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_analyst(
    payload: AdminCreateAnalystRequest,
    request: Request,
    admin_user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    """Create a new Security Analyst after verifying the Admin's current password."""
    client_ip = get_client_ip(request)
    email = payload.email.strip().lower()

    valid_pw, pw_msg = validate_password_strength(payload.password)
    if not valid_pw:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pw_msg)

    with get_db() as conn:
        admin_row = conn.execute(
            "SELECT id, email, password_hash FROM users WHERE id = ?",
            (admin_user["id"],),
        ).fetchone()
        if not admin_row or not verify_password(payload.admin_password, admin_row["password_hash"]):
            record_audit_event(
                conn,
                event_type="ADMIN_CREATE_ANALYST_AUTH_FAILED",
                actor_user_id=admin_user["id"],
                actor_email=admin_user["email"],
                actor_role="ADMIN",
                target_type="USER",
                target_id=email,
                summary=f"Failed Admin password verification while creating analyst {email}",
                ip_address=client_ip,
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin password verification failed.",
            )

        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A user with this email already exists.",
            )

        display_name = (payload.name or email.split("@")[0].replace(".", " ").title()).strip()[:100]
        now = utc_now_iso()
        cursor = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, role, is_seeded_admin, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (display_name, email, hash_password(payload.password), UserRole.SECURITY_ANALYST.value, now),
        )
        inserted = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        new_id = int(inserted["id"]) if inserted else int(cursor.lastrowid)

        record_audit_event(
            conn,
            event_type="ADMIN_CREATED_ANALYST",
            actor_user_id=admin_user["id"],
            actor_email=admin_user["email"],
            actor_role="ADMIN",
            target_type="USER",
            target_id=str(new_id),
            summary=f"Admin {admin_user['email']} created Security Analyst {email}",
            details={"created_email": email, "role": "SECURITY_ANALYST"},
            ip_address=client_ip,
        )

        row = conn.execute(
            "SELECT id, name, email, role, is_seeded_admin, created_at FROM users WHERE id = ?",
            (new_id,),
        ).fetchone()

    return {"status": "ok", "user": dict(row)}


@router.delete("/users/{user_id}")
def delete_analyst(
    user_id: int,
    payload: AdminDeleteAnalystRequest,
    request: Request,
    admin_user: dict[str, Any] = Depends(require_admin),
) -> dict[str, str]:
    """Delete a Security Analyst after verifying the Admin password. Never deletes seeded Admin."""
    client_ip = get_client_ip(request)

    with get_db() as conn:
        admin_row = conn.execute(
            "SELECT id, email, password_hash FROM users WHERE id = ?",
            (admin_user["id"],),
        ).fetchone()
        if not admin_row or not verify_password(payload.admin_password, admin_row["password_hash"]):
            record_audit_event(
                conn,
                event_type="ADMIN_DELETE_ANALYST_AUTH_FAILED",
                actor_user_id=admin_user["id"],
                actor_email=admin_user["email"],
                actor_role="ADMIN",
                target_type="USER",
                target_id=str(user_id),
                summary=f"Failed Admin password verification while deleting user ID {user_id}",
                ip_address=client_ip,
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin password verification failed.",
            )

        target = conn.execute(
            "SELECT id, email, role, is_seeded_admin FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not target:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found.",
            )

        if target["is_seeded_admin"] or target["role"] == "ADMIN" or target["id"] == admin_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Seeded Admin and Administrator accounts cannot be deleted.",
            )

        # Foreign keys use ON DELETE SET NULL while retaining email strings in audit/case logs
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        record_audit_event(
            conn,
            event_type="ADMIN_DELETED_ANALYST",
            actor_user_id=admin_user["id"],
            actor_email=admin_user["email"],
            actor_role="ADMIN",
            target_type="USER",
            target_id=str(user_id),
            summary=f"Admin {admin_user['email']} deleted Security Analyst {target['email']}",
            details={"deleted_email": target["email"]},
            ip_address=client_ip,
        )

    return {"status": "ok", "message": f"Analyst {target['email']} deleted cleanly."}


@router.get("/logins")
def get_global_login_audits(
    admin_user: dict[str, Any] = Depends(require_admin),
    search: str = Query(default="", max_length=120),
    role: str = Query(default="ALL", max_length=30),
    login_status: str = Query(default="ALL", alias="status", max_length=20),
    date_from: str = Query(default="", max_length=32),
    date_to: str = Query(default="", max_length=32),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
) -> dict[str, Any]:
    """Server-side searchable, filterable, paginated global login audit log (Admin only)."""
    clauses = ["1=1"]
    params: list[Any] = []

    if search.strip():
        clauses.append("LOWER(user_email) LIKE ?")
        params.append(f"%{search.strip().lower()}%")
    if role and role != "ALL":
        clauses.append("role = ?")
        params.append(role)
    if login_status and login_status != "ALL":
        clauses.append("status = ?")
        params.append(login_status)
    if date_from.strip():
        clauses.append("timestamp >= ?")
        params.append(date_from.strip())
    if date_to.strip():
        # Include the full end day if only YYYY-MM-DD is provided
        dt_to = date_to.strip()
        if len(dt_to) == 10:
            dt_to = f"{dt_to}T23:59:59.999999+00:00"
        clauses.append("timestamp <= ?")
        params.append(dt_to)

    where_sql = " AND ".join(clauses)
    offset = (page - 1) * page_size

    with get_db() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) AS c FROM login_logs WHERE {where_sql}",
            params,
        ).fetchone()["c"]
        rows = conn.execute(
            f"""
            SELECT id, user_id, user_email, role, timestamp, ip_address, user_agent, status
            FROM login_logs
            WHERE {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, page_size, offset],
        ).fetchall()

    return {
        "items": [dict(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


@router.get("/firewall/blocked")
def get_admin_blocked_ips(
    admin_user: dict[str, Any] = Depends(require_admin),
    include_history: bool = Query(default=True),
) -> dict[str, Any]:
    """List blocked source IPs (active and historical unblocked records)."""
    with get_db() as conn:
        if include_history:
            rows = conn.execute(
                "SELECT * FROM blocked_ips ORDER BY is_active DESC, id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY id DESC"
            ).fetchall()
    return {"blocked_ips": [dict(r) for r in rows]}


@router.post("/firewall/unblock")
def admin_unblock_ip(
    payload: AdminUnblockIPRequest,
    request: Request,
    admin_user: dict[str, Any] = Depends(require_admin),
) -> dict[str, str]:
    """Soft-unblock an IP after Admin password verification, preserving audit history."""
    client_ip = get_client_ip(request)
    with get_db() as conn:
        admin_row = conn.execute(
            "SELECT id, email, password_hash FROM users WHERE id = ?",
            (admin_user["id"],),
        ).fetchone()
        if not admin_row or not verify_password(payload.admin_password, admin_row["password_hash"]):
            record_audit_event(
                conn,
                event_type="ADMIN_UNBLOCK_AUTH_FAILED",
                actor_user_id=admin_user["id"],
                actor_email=admin_user["email"],
                actor_role="ADMIN",
                target_type="IP_ADDRESS",
                target_id=payload.ip_address,
                summary=f"Failed Admin password verification while unblocking {payload.ip_address}",
                ip_address=client_ip,
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin password verification failed.",
            )

        success = unblock_source_ip(
            conn,
            ip_address=payload.ip_address,
            admin_user_id=admin_user["id"],
            admin_email=admin_user["email"],
            client_ip=client_ip,
        )
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"IP '{payload.ip_address}' does not have an active firewall block.",
            )

    return {
        "status": "ok",
        "message": f"IP {payload.ip_address} unblocked. Historical block record preserved.",
    }
