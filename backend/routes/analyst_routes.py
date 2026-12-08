"""Security Analyst routes: strictly scoped login history."""

from typing import Any

from fastapi import APIRouter, Depends, Query

from backend.database import get_db
from backend.dependencies import require_analyst

router = APIRouter(prefix="/api/analyst", tags=["Analyst"])


@router.get("/my-logins")
def get_my_login_history(
    analyst_user: dict[str, Any] = Depends(require_analyst),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    """Return login history strictly for the JWT-authenticated analyst (never accepts user ID)."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, user_email, role, timestamp, ip_address, user_agent, status
            FROM login_logs
            WHERE user_id = ? OR LOWER(user_email) = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (analyst_user["id"], analyst_user["email"].lower(), limit),
        ).fetchall()
    return {
        "analyst_email": analyst_user["email"],
        "items": [dict(r) for r in rows],
    }
