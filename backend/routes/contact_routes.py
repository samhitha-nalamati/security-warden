"""Public Contact Us backend route persisting inquiries to SQLite."""

import os

from fastapi import APIRouter, HTTPException, Request, status

from backend.auth import rate_limiter
from backend.database import get_db
from backend.schemas import ContactRequest
from backend.utils.audit import get_client_ip, utc_now_iso

router = APIRouter(prefix="/api/contact", tags=["Contact"])


@router.post("", status_code=status.HTTP_201_CREATED)
def submit_contact_inquiry(payload: ContactRequest, request: Request) -> dict[str, str]:
    """Validate and persist a contact inquiry to contact_inquiries."""
    client_ip = get_client_ip(request)
    try:
        limit = max(3, int(os.getenv("RATE_LIMIT_CONTACT_PER_MIN", "15")))
    except ValueError:
        limit = 15
    if not rate_limiter.check_and_record(f"contact:{client_ip}", max_requests=limit, window_seconds=60):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many contact submissions. Please wait a minute before trying again.",
        )

    now = utc_now_iso()
    with get_db() as conn:
        cursor = conn.execute(
            """
            INSERT INTO contact_inquiries (
                full_name, email, subject, message, ip_address, status, created_at
            ) VALUES (?, ?, ?, ?, ?, 'RECORDED', ?)
            """,
            (
                payload.full_name.strip(),
                payload.email.strip().lower(),
                payload.subject.strip(),
                payload.message.strip(),
                client_ip,
                now,
            ),
        )
        inquiry_id = cursor.lastrowid

    return {
        "status": "RECORDED",
        "inquiry_id": str(inquiry_id),
        "message": (
            f"Your inquiry (Reference #{inquiry_id}) has been recorded in the Security Warden system. "
            "Note: No external email dispatch is active in this environment; inquiries are stored in the SOC database."
        ),
    }
