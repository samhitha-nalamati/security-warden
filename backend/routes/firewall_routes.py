"""Firewall control routes (protected behind RBAC and Admin password verification)."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.auth import verify_password
from backend.database import get_db
from backend.dependencies import require_admin, require_authenticated_user
from backend.firewall import block_source_ip, unblock_source_ip
from backend.schemas import AdminUnblockIPRequest, FirewallBlockRequest
from backend.utils.audit import get_client_ip, record_audit_event

router = APIRouter(prefix="/api/firewall", tags=["Firewall"])


@router.get("/blocked")
def list_blocked_ips(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """List active blocked source IPs for authenticated SOC personnel."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY id DESC"
        ).fetchall()
    return {"blocked_ips": [dict(r) for r in rows]}


@router.post("/block", status_code=status.HTTP_201_CREATED)
def manual_firewall_block(
    payload: FirewallBlockRequest,
    request: Request,
    admin_user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    """Restricted firewall block endpoint (Admin only; analysts must use /api/threats/{case_id}/decide)."""
    client_ip = get_client_ip(request)
    with get_db() as conn:
        record = block_source_ip(
            conn,
            ip_address=payload.ip_address,
            case_id=payload.case_id,
            threat_reason=payload.threat_reason,
            approved_by_user_id=admin_user["id"],
            approved_by_email=admin_user["email"],
            actor_role="ADMIN",
            client_ip=client_ip,
        )
    return {"status": "ok", "block": record}


@router.post("/unblock")
def firewall_unblock(
    payload: AdminUnblockIPRequest,
    request: Request,
    admin_user: dict[str, Any] = Depends(require_admin),
) -> dict[str, str]:
    """Unblock a source IP (Admin authorization + password verification required)."""
    client_ip = get_client_ip(request)
    with get_db() as conn:
        admin_row = conn.execute(
            "SELECT id, email, password_hash FROM users WHERE id = ?",
            (admin_user["id"],),
        ).fetchone()
        if not admin_row or not verify_password(payload.admin_password, admin_row["password_hash"]):
            record_audit_event(
                conn,
                event_type="FIREWALL_UNBLOCK_AUTH_FAILED",
                actor_user_id=admin_user["id"],
                actor_email=admin_user["email"],
                actor_role="ADMIN",
                target_type="IP_ADDRESS",
                target_id=payload.ip_address,
                summary=f"Failed Admin password check for firewall unblock of {payload.ip_address}",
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
                detail=f"No active block found for IP '{payload.ip_address}'.",
            )
    return {"status": "ok", "message": f"IP {payload.ip_address} unblocked cleanly."}
