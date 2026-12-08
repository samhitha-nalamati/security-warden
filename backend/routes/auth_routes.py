"""Authentication routes: register (always SECURITY_ANALYST), login, logout, me."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.auth import (
    create_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from backend.database import get_db
from backend.dependencies import enforce_auth_rate_limit, get_current_user
from backend.models import UserRole
from backend.schemas import AuthResponse, LoginRequest, RegisterRequest, UserPublic
from backend.utils.audit import get_client_ip, record_audit_event, record_login_attempt, utc_now_iso

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register_analyst(payload: RegisterRequest, request: Request) -> AuthResponse:
    """Register a new Security Analyst account. Role is strictly fixed to SECURITY_ANALYST."""
    email = payload.email.strip().lower()
    enforce_auth_rate_limit(request, account_key=email)

    if payload.password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password and confirmation password do not match.",
        )

    valid_pw, pw_msg = validate_password_strength(payload.password)
    if not valid_pw:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pw_msg)

    client_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "Unknown")
    now = utc_now_iso()

    with get_db() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email address already exists.",
            )

        pw_hash = hash_password(payload.password)
        cursor = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, role, is_seeded_admin, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (payload.full_name, email, pw_hash, UserRole.SECURITY_ANALYST.value, now),
        )
        inserted_row = conn.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()
        user_id = int(inserted_row["id"]) if inserted_row else int(cursor.lastrowid)

        record_audit_event(
            conn,
            event_type="ANALYST_REGISTERED",
            actor_user_id=user_id,
            actor_email=email,
            actor_role=UserRole.SECURITY_ANALYST.value,
            target_type="USER",
            target_id=str(user_id),
            summary=f"New Security Analyst registered: {email}",
            ip_address=client_ip,
        )
        record_login_attempt(
            conn,
            user_id=user_id,
            user_email=email,
            role=UserRole.SECURITY_ANALYST.value,
            ip_address=client_ip,
            user_agent=user_agent,
            status="SUCCESS",
        )

    token, _, expire_minutes = create_access_token(
        user_id=user_id,
        email=email,
        role=UserRole.SECURITY_ANALYST.value,
    )
    return AuthResponse(
        access_token=token,
        expires_in_minutes=expire_minutes,
        user=UserPublic(
            id=user_id,
            name=payload.full_name,
            email=email,
            role="SECURITY_ANALYST",
            is_seeded_admin=False,
            created_at=now,
        ),
    )


@router.post("/login", response_model=AuthResponse)
def login(payload: LoginRequest, request: Request) -> AuthResponse:
    """Authenticate an Admin or Security Analyst and record login audit telemetry."""
    email = payload.email.strip().lower()
    enforce_auth_rate_limit(request, account_key=email)
    client_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "Unknown")

    with get_db() as conn:
        user_row = conn.execute(
            "SELECT id, name, email, password_hash, role, is_seeded_admin, created_at FROM users WHERE email = ?",
            (email,),
        ).fetchone()

        if not user_row or not verify_password(payload.password, user_row["password_hash"]):
            record_login_attempt(
                conn,
                user_id=user_row["id"] if user_row else None,
                user_email=email,
                role="UNKNOWN",
                ip_address=client_ip,
                user_agent=user_agent,
                status="FAILED",
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )

        record_login_attempt(
            conn,
            user_id=user_row["id"],
            user_email=user_row["email"],
            role=user_row["role"],
            ip_address=client_ip,
            user_agent=user_agent,
            status="SUCCESS",
        )

    token, _, expire_minutes = create_access_token(
        user_id=int(user_row["id"]),
        email=str(user_row["email"]),
        role=str(user_row["role"]),
    )
    return AuthResponse(
        access_token=token,
        expires_in_minutes=expire_minutes,
        user=UserPublic(
            id=int(user_row["id"]),
            name=str(user_row["name"]),
            email=str(user_row["email"]),
            role=str(user_row["role"]),
            is_seeded_admin=bool(int(user_row["is_seeded_admin"] or 0)),
            created_at=str(user_row["created_at"]),
        ),
    )


@router.post("/logout")
def logout(current_user: dict[str, Any] = Depends(get_current_user)) -> dict[str, str]:
    """Revoke the active JWT token identifier (jti) on the backend."""
    with get_db() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO revoked_tokens (jti, expires_at, revoked_at)
            VALUES (?, ?, ?)
            """,
            (current_user["jti"], current_user["exp"], utc_now_iso()),
        )
    return {"status": "ok", "message": "Session terminated and token revoked."}


@router.get("/me", response_model=UserPublic)
def get_me(current_user: dict[str, Any] = Depends(get_current_user)) -> UserPublic:
    """Return the currently authenticated user's profile."""
    return UserPublic(
        id=current_user["id"],
        name=current_user["name"],
        email=current_user["email"],
        role=current_user["role"],
        is_seeded_admin=current_user["is_seeded_admin"],
        created_at=current_user["created_at"],
    )
