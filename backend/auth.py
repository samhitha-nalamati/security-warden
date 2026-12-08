"""Authentication, password policy, JWT issuance/verification, and rate limiting."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any
import os
import re
import secrets
import threading
import time
import uuid

from dotenv import load_dotenv
import jwt
from passlib.context import CryptContext

load_dotenv()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Cached DB-backed JWT fallback secret keyed by active DB target so serverless containers share one secret.
_DB_FALLBACK_CACHE: dict[tuple[Any, str], str] = {}
_SECRET_LOCK = threading.Lock()

PASSWORD_POLICY_REGEX = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,128}$"
)


def get_jwt_secret() -> str:
    """Return JWT signing secret from JWT_SECRET_KEY / JWT_SECRET env or DB-backed fallback."""
    secret = os.getenv("JWT_SECRET_KEY", "").strip() or os.getenv("JWT_SECRET", "").strip()
    if secret:
        return secret

    from backend.database import get_db, get_db_path, get_turso_config
    from backend.utils.audit import utc_now_iso

    cache_key = (get_turso_config(), get_db_path())
    with _SECRET_LOCK:
        cached = _DB_FALLBACK_CACHE.get(cache_key)
        if cached:
            return cached
        try:
            with get_db() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS system_config (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                row = conn.execute(
                    "SELECT value FROM system_config WHERE key = 'jwt_signing_secret'"
                ).fetchone()
                if row and row["value"]:
                    secret_val = str(row["value"])
                else:
                    secret_val = secrets.token_urlsafe(48)
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO system_config (key, value, updated_at)
                        VALUES ('jwt_signing_secret', ?, ?)
                        """,
                        (secret_val, utc_now_iso()),
                    )
                    conn.commit()
                    row = conn.execute(
                        "SELECT value FROM system_config WHERE key = 'jwt_signing_secret'"
                    ).fetchone()
                    if row and row["value"]:
                        secret_val = str(row["value"])
                _DB_FALLBACK_CACHE[cache_key] = secret_val
                return secret_val
        except Exception:
            # Last-resort ephemeral fallback if DB is temporarily unreachable
            fallback = _DB_FALLBACK_CACHE.get(cache_key) or secrets.token_urlsafe(48)
            _DB_FALLBACK_CACHE[cache_key] = fallback
            return fallback


def get_jwt_algorithm() -> str:
    return os.getenv("JWT_ALGORITHM", "HS256").strip() or "HS256"


def get_jwt_expire_minutes() -> int:
    try:
        return max(5, int(os.getenv("JWT_EXPIRE_MINUTES", "480")))
    except ValueError:
        return 480


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not plain_password or not password_hash:
        return False
    try:
        return pwd_context.verify(plain_password, password_hash)
    except Exception:
        return False


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce minimum length and mixed character classes."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must contain at least one special character."
    return True, ""


def create_access_token(user_id: int, email: str, role: str) -> tuple[str, str, int]:
    """Create a signed JWT token and return (token, jti, expire_minutes)."""
    expire_minutes = get_jwt_expire_minutes()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=expire_minutes)
    jti = uuid.uuid4().hex
    payload = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, get_jwt_secret(), algorithm=get_jwt_algorithm())
    return token, jti, expire_minutes


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT access token."""
    return jwt.decode(
        token,
        get_jwt_secret(),
        algorithms=[get_jwt_algorithm()],
        options={"require": ["sub", "email", "role", "jti", "exp"]},
    )


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by scope and identifier."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key: str, max_requests: int, window_seconds: int = 60) -> bool:
        """Return True if allowed (and record attempt), False if rate limit exceeded."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        """Clear all rate limit buckets (used in test isolation)."""
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()
