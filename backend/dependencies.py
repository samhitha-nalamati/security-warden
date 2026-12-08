"""FastAPI authentication, RBAC, and rate-limiting dependencies."""

from datetime import datetime, timezone
import logging
import os
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from backend.auth import decode_access_token, rate_limiter
from backend.database import get_db
from backend.models import UserRole
from backend.utils.audit import get_client_ip

logger = logging.getLogger("security_warden.auth")
bearer_scheme = HTTPBearer(auto_error=False)


def _extract_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str:
    # 1. HTTPBearer credentials
    if credentials and credentials.scheme.lower() == "bearer" and credentials.credentials:
        return credentials.credentials.strip()
    # 2. Authorization / X-Forwarded-Authorization headers
    for header_name in ("authorization", "x-forwarded-authorization"):
        raw_auth = request.headers.get(header_name, "").strip()
        if raw_auth.lower().startswith("bearer "):
            token = raw_auth[7:].strip()
            if token:
                return token
        elif raw_auth and raw_auth.count(".") == 2:
            return raw_auth
    # 3. X-Auth-Token header (survives proxies that strip Authorization)
    x_auth = request.headers.get("x-auth-token", "").strip()
    if x_auth:
        if x_auth.lower().startswith("bearer "):
            x_auth = x_auth[7:].strip()
        if x_auth:
            return x_auth
    # 4. Query parameter fallback for SSE / polling
    query_token = request.query_params.get("token", "").strip()
    if query_token:
        return query_token
    logger.warning("401 on %s: missing Bearer / X-Auth-Token credentials", request.url.path)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication credentials were not provided.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(token: str = Depends(_extract_token)) -> dict[str, Any]:
    """Validate JWT signature, expiration, revocation list, and live user record."""
    try:
        payload = decode_access_token(token)
    except jwt.ExpiredSignatureError:
        logger.warning("401: JWT expired")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token has expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError as exc:
        logger.warning("401: invalid JWT (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    jti = payload.get("jti")
    user_id_raw = payload.get("sub")
    try:
        user_id = int(user_id_raw)
    except (TypeError, ValueError):
        logger.warning("401: malformed JWT subject")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token subject.",
        )

    with get_db() as conn:
        revoked = conn.execute(
            "SELECT jti FROM revoked_tokens WHERE jti = ?",
            (jti,),
        ).fetchone()
        if revoked:
            logger.warning("401: revoked JWT jti")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been logged out or revoked.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        user_row = conn.execute(
            "SELECT id, name, email, role, is_seeded_admin, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not user_row and hasattr(conn, "sync"):
            # Pull latest Turso state in case the user was just created/seeded on another instance
            conn.sync()
            user_row = conn.execute(
                "SELECT id, name, email, role, is_seeded_admin, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()

    if not user_row:
        logger.warning("401: user id=%s not found in users table", user_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return {
        "id": int(user_row["id"]),
        "name": str(user_row["name"]),
        "email": str(user_row["email"]),
        "role": str(user_row["role"]),
        "is_seeded_admin": bool(int(user_row["is_seeded_admin"] or 0)),
        "created_at": str(user_row["created_at"]),
        "jti": str(jti),
        "exp": datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc).isoformat(),
    }


def require_authenticated_user(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Allow any authenticated user with a valid ADMIN or SECURITY_ANALYST role."""
    if current_user.get("role") not in (UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: unrecognized security role.",
        )
    return current_user


def require_admin(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Strictly require ADMIN role on backend endpoints."""
    if current_user.get("role") != UserRole.ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Administrator privileges required.",
        )
    return current_user


def require_analyst(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """Strictly require SECURITY_ANALYST role for analyst investigation & decision endpoints."""
    if current_user.get("role") != UserRole.SECURITY_ANALYST.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Security Analyst privileges required.",
        )
    return current_user


def enforce_auth_rate_limit(request: Request, account_key: str | None = None) -> None:
    """Enforce per-IP and optional per-account rate limits on auth and verification routes."""
    try:
        ip_limit = max(3, int(os.getenv("RATE_LIMIT_LOGIN_PER_MIN", "30")))
    except ValueError:
        ip_limit = 30
    client_ip = get_client_ip(request)
    if not rate_limiter.check_and_record(f"auth_ip:{client_ip}", max_requests=ip_limit, window_seconds=60):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts from this IP. Please wait 60 seconds.",
        )
    if account_key:
        acct_limit = max(3, int(os.getenv("RATE_LIMIT_ACCOUNT_PER_MIN", "20")))
        if not rate_limiter.check_and_record(
            f"auth_acct:{account_key.lower()}", max_requests=acct_limit, window_seconds=60
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts for this account. Please wait 60 seconds.",
            )
