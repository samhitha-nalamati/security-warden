"""Authentication, password policy, JWT issuance/verification, and rate limiting."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import os
import re
import secrets
import threading
import time
import uuid

import jwt
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Ephemeral fallback only for local unconfigured dev/tests; never a static hardcoded literal.
_RUNTIME_FALLBACK_SECRET = secrets.token_urlsafe(48)

PASSWORD_POLICY_REGEX = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,128}$"
)


def get_jwt_secret() -> str:
    """Return JWT signing secret from environment or runtime fallback."""
    secret = os.getenv("JWT_SECRET_KEY", "").strip()
    return secret if secret else _RUNTIME_FALLBACK_SECRET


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
