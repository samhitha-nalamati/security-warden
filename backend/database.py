"""Database configuration, schema initialization, and connection management."""

from contextlib import contextmanager
import os
import sqlite3
from typing import Iterator

from dotenv import load_dotenv

from backend.utils.audit import utc_now_iso
from backend.utils.hashing import EICAR_SHA256, SAMPLE_SAFE_SHA256

load_dotenv()

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def is_serverless_env() -> bool:
    """Return True when running on Vercel serverless runtime."""
    return bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))


def get_db_path() -> str:
    """Resolve the active SQLite database path for local or Vercel environments."""
    override = os.getenv("DATABASE_PATH", "").strip()
    if override:
        return override
    if is_serverless_env():
        return "/tmp/security_warden.db"
    return os.path.join(PROJECT_ROOT, "security_warden.db")


def get_quarantine_dir() -> str:
    """Return the quarantine directory path outside the web root."""
    override = os.getenv("QUARANTINE_DIR", "").strip()
    base = override if override else (
        "/tmp/quarantine_store"
        if is_serverless_env()
        else os.path.join(PROJECT_ROOT, "quarantine_store")
    )
    os.makedirs(base, exist_ok=True)
    return base


def get_delivery_dir() -> str:
    """Return the authorized destination delivery directory path outside the web root."""
    override = os.getenv("DELIVERY_DIR", "").strip()
    base = override if override else (
        "/tmp/dest_delivery"
        if is_serverless_env()
        else os.path.join(PROJECT_ROOT, "dest_delivery")
    )
    os.makedirs(base, exist_ok=True)
    return base


def connect_db() -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys enabled."""
    db_path = get_db_path()
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
    except sqlite3.DatabaseError:
        pass
    return conn


@contextmanager
def get_db() -> Iterator[sqlite3.Connection]:
    """Context manager yielding a transactional SQLite connection."""
    conn = connect_db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'SECURITY_ANALYST')),
    is_seeded_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    user_email TEXT NOT NULL,
    role TEXT,
    timestamp TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED'))
);

CREATE TABLE IF NOT EXISTS known_good_hashes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT UNIQUE NOT NULL,
    description TEXT,
    added_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    added_by_email TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS known_bad_hashes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT UNIQUE NOT NULL,
    threat_name TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    mitre_attack_id TEXT,
    mitre_attack_name TEXT,
    description TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intercepted_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT UNIQUE NOT NULL,
    idempotency_key TEXT UNIQUE,
    filename TEXT NOT NULL,
    storage_name TEXT,
    file_size INTEGER NOT NULL,
    content_type TEXT,
    sha256 TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dest_ip TEXT NOT NULL,
    detection_trigger TEXT NOT NULL,
    detection_status TEXT NOT NULL CHECK(detection_status IN ('SAFE', 'SUSPICIOUS', 'MALICIOUS')),
    file_state TEXT NOT NULL CHECK(file_state IN ('DELIVERED', 'QUARANTINED', 'PURGED', 'BLOCKED')),
    decision_status TEXT NOT NULL CHECK(decision_status IN ('AUTO_DELIVERED', 'PENDING', 'APPROVED', 'REJECTED_ALLOWED', 'POSTPONED')),
    static_score INTEGER NOT NULL DEFAULT 0,
    dynamic_score INTEGER NOT NULL DEFAULT 0,
    shannon_entropy REAL NOT NULL DEFAULT 0.0,
    flagged_indicators_json TEXT NOT NULL DEFAULT '[]',
    static_breakdown_json TEXT NOT NULL DEFAULT '{}',
    dynamic_breakdown_json TEXT NOT NULL DEFAULT '{}',
    threat_type TEXT,
    severity TEXT CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    confidence_score INTEGER NOT NULL DEFAULT 0,
    mitre_attack_id TEXT,
    mitre_attack_name TEXT,
    threat_description TEXT,
    reasoning_summary TEXT,
    mitigation_measures_json TEXT NOT NULL DEFAULT '[]',
    ai_source TEXT NOT NULL DEFAULT 'DETERMINISTIC_FALLBACK',
    verified_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    verified_by_email TEXT,
    verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_narration_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES intercepted_files(case_id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    message TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'INFO',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    case_id TEXT REFERENCES intercepted_files(case_id) ON DELETE SET NULL,
    threat_reason TEXT NOT NULL,
    approved_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    approved_by_email TEXT NOT NULL,
    blocked_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    unblocked_at TEXT,
    unblocked_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    unblocked_by_email TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_email TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    ip_address TEXT,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contact_inquiries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    ip_address TEXT,
    status TEXT NOT NULL DEFAULT 'RECORDED',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_logs_email_ts ON login_logs(user_email, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_login_logs_status ON login_logs(status);
CREATE INDEX IF NOT EXISTS idx_intercepted_files_case_id ON intercepted_files(case_id);
CREATE INDEX IF NOT EXISTS idx_intercepted_files_sha256 ON intercepted_files(sha256);
CREATE INDEX IF NOT EXISTS idx_intercepted_files_src_ip_created ON intercepted_files(src_ip, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_intercepted_files_decision ON intercepted_files(decision_status);
CREATE INDEX IF NOT EXISTS idx_agent_narration_case_ts ON agent_narration_logs(case_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_active ON blocked_ips(ip_address, is_active);
CREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events(timestamp DESC);
"""


def init_db() -> None:
    """Create all tables, indexes, and seed initial demonstration intelligence and Admin account."""
    from passlib.context import CryptContext

    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

    admin_name = os.getenv("ADMIN_NAME", "Alex").strip() or "Alex"
    admin_email = os.getenv("ADMIN_EMAIL", "alex@securitywarden.io").strip().lower()
    admin_password = os.getenv("ADMIN_INITIAL_PASSWORD", "Admin@123")

    with get_db() as conn:
        conn.executescript(SCHEMA_SQL)

        # Seed Admin account only if it does not already exist
        existing_admin = conn.execute(
            "SELECT id FROM users WHERE email = ? OR is_seeded_admin = 1",
            (admin_email,),
        ).fetchone()
        if not existing_admin:
            conn.execute(
                """
                INSERT INTO users (name, email, password_hash, role, is_seeded_admin, created_at)
                VALUES (?, ?, ?, 'ADMIN', 1, ?)
                """,
                (admin_name, admin_email, pwd_context.hash(admin_password), utc_now_iso()),
            )

        # Seed EICAR standard antivirus test signature (never executed; detection test artifact only)
        conn.execute(
            """
            INSERT OR IGNORE INTO known_bad_hashes (
                sha256, threat_name, threat_type, severity,
                mitre_attack_id, mitre_attack_name, description, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                EICAR_SHA256,
                "EICAR-Standard-Antivirus-Test-File",
                "Trojan / Dropper",
                "CRITICAL",
                "T1204.002",
                "User Execution: Malicious File",
                (
                    "Standard EICAR harmless anti-malware test signature seeded for "
                    "deterministic threat-intelligence verification."
                ),
                utc_now_iso(),
            ),
        )

        # Seed a harmless sample known-good hash for known-good pipeline verification
        conn.execute(
            """
            INSERT OR IGNORE INTO known_good_hashes (
                sha256, description, added_by_user_id, added_by_email, created_at
            ) VALUES (?, ?, NULL, 'system@securitywarden.io', ?)
            """,
            (
                SAMPLE_SAFE_SHA256,
                "Security Warden Sample Safe Configuration v1.0",
                utc_now_iso(),
            ),
        )
