"""Tests for the sqlite3.Row-compatible Turso Cloud SQLite wrapper and end-to-end auth flow."""

import sqlite3
import sys
import types

from backend.database import (
    TursoConnectionWrapper,
    TursoCursorWrapper,
    TursoRow,
    connect_db,
    get_db,
    get_turso_replica_path,
    init_db,
)


def test_turso_row_supports_dict_and_index_access():
    row = TursoRow(["id", "email", "role"], (7, "analyst@securitywarden.io", "SECURITY_ANALYST"))
    assert row["id"] == 7
    assert row["email"] == "analyst@securitywarden.io"
    assert row[0] == 7
    assert row[1] == "analyst@securitywarden.io"
    assert dict(row) == {
        "id": 7,
        "email": "analyst@securitywarden.io",
        "role": "SECURITY_ANALYST",
    }
    assert list(row.keys()) == ["id", "email", "role"]


def test_turso_cursor_handles_string_and_tuple_descriptions():
    class StringDescCursor:
        description = ["id", "email"]

        def fetchone(self):
            return (42, "strdesc@securitywarden.io")

        def fetchall(self):
            return [(42, "strdesc@securitywarden.io")]

    cur = TursoCursorWrapper(StringDescCursor())
    row = cur.fetchone()
    assert row is not None
    assert row["id"] == 42
    assert row["email"] == "strdesc@securitywarden.io"
    assert row[0] == 42


def test_turso_wrapper_remote_connect_and_sync_behavior(tmp_path, monkeypatch):
    backing_file = tmp_path / "backing.db"
    sync_calls = []

    class FakeLibsqlConnection:
        def __init__(self, raw_conn: sqlite3.Connection) -> None:
            self._raw = raw_conn

        def execute(self, sql: str, params=()):
            return self._raw.execute(sql, params) if params else self._raw.execute(sql)

        def executemany(self, sql: str, seq):
            return self._raw.executemany(sql, seq)

        def executescript(self, script: str):
            return self._raw.executescript(script)

        def cursor(self):
            return self._raw.cursor()

        def commit(self):
            self._raw.commit()

        def rollback(self):
            self._raw.rollback()

        def sync(self):
            sync_calls.append("sync")

        def close(self):
            self._raw.close()

    captured_connect_args = {}

    def fake_connect(turso_url: str, *, auth_token: str = "", isolation_level=None):
        captured_connect_args["turso_url"] = turso_url
        captured_connect_args["auth_token"] = auth_token
        captured_connect_args["isolation_level"] = isolation_level
        raw = sqlite3.connect(str(backing_file), check_same_thread=False)
        return FakeLibsqlConnection(raw)

    fake_module = types.ModuleType("libsql")
    fake_module.connect = fake_connect
    monkeypatch.setitem(sys.modules, "libsql", fake_module)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://security-warden-demo.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "fake-turso-jwt-token")
    monkeypatch.setenv("VERCEL", "1")

    assert get_turso_replica_path() == "/tmp/security_warden_replica.db"

    with get_db() as conn:
        assert isinstance(conn, TursoConnectionWrapper)
        conn.executescript("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);")
        conn.execute("INSERT INTO items (name) VALUES (?)", ("sentinel",))

        row = conn.execute("SELECT id, name FROM items WHERE name = ?", ("sentinel",)).fetchone()
        assert row is not None
        assert row["id"] == 1
        assert row["name"] == "sentinel"
        assert row[0] == 1
        assert row[1] == "sentinel"
        assert dict(row) == {"id": 1, "name": "sentinel"}

        all_rows = conn.execute("SELECT id, name FROM items").fetchall()
        assert len(all_rows) == 1
        assert all_rows[0]["name"] == "sentinel"

    assert captured_connect_args == {
        "turso_url": "libsql://security-warden-demo.turso.io",
        "auth_token": "fake-turso-jwt-token",
        "isolation_level": None,
    }

    # Verify sync_enabled=True syncs on executescript, commit, and __exit__
    raw_synced = sqlite3.connect(str(backing_file), check_same_thread=False)
    synced_conn = TursoConnectionWrapper(FakeLibsqlConnection(raw_synced), sync_enabled=True)
    with synced_conn as sc:
        sc.executescript("CREATE TABLE IF NOT EXISTS synced_t (id INTEGER PRIMARY KEY);")
        assert sync_calls == ["sync"]
        sc.execute("INSERT INTO synced_t (id) VALUES (10)")
        sc.commit()
        assert sync_calls == ["sync", "sync"]
    assert sync_calls == ["sync", "sync", "sync"]
    synced_conn.close()

    # Verify local replica path when VERCEL is unset
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.delenv("VERCEL_ENV", raising=False)
    assert get_turso_replica_path() == "./security_warden_replica.db"

    # Verify fallback to sqlite3.Connection when TURSO_DATABASE_URL is unset
    monkeypatch.setenv("TURSO_DATABASE_URL", "")
    local_conn = connect_db()
    try:
        assert isinstance(local_conn, sqlite3.Connection)
    finally:
        local_conn.close()


def test_real_libsql_driver_compatibility_with_schema(tmp_path):
    """Verify TursoConnectionWrapper works cleanly against the real installed libsql driver."""
    import libsql

    from backend.database import SCHEMA_SQL

    db_file = tmp_path / "real_libsql.db"
    raw = libsql.connect(str(db_file))
    conn = TursoConnectionWrapper(raw, sync_enabled=False)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.execute(
            "INSERT INTO users (name, email, password_hash, role, is_seeded_admin, created_at) VALUES (?, ?, ?, 'ADMIN', 1, '2026-01-01T00:00:00Z')",
            ("Alex", "alex@securitywarden.io", "hash"),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, email, role FROM users WHERE email = ?",
            ("alex@securitywarden.io",),
        ).fetchone()
        assert row is not None
        assert row["email"] == "alex@securitywarden.io"
        assert row[2] == "ADMIN"
        assert dict(row)["role"] == "ADMIN"
    finally:
        conn.close()


def test_turso_register_login_threats_and_agent_logs_return_200(tmp_path, monkeypatch):
    """Register, login, and query /api/threats and /api/agent/logs through TursoConnectionWrapper."""
    import libsql
    from fastapi.testclient import TestClient

    db_file = tmp_path / "turso_e2e.db"
    real_libsql_connect = libsql.connect

    def fake_remote_connect(turso_url: str, *, auth_token: str = "", isolation_level=None):
        return real_libsql_connect(str(db_file))

    fake_module = types.ModuleType("libsql")
    fake_module.connect = fake_remote_connect
    monkeypatch.setitem(sys.modules, "libsql", fake_module)
    monkeypatch.setenv("TURSO_DATABASE_URL", "libsql://e2e-demo.turso.io")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "e2e-fake-token")

    init_db()
    from api.index import app

    client = TestClient(app)

    reg = client.post(
        "/api/auth/register",
        json={
            "full_name": "Turso Analyst",
            "email": "turso.analyst@securitywarden.io",
            "password": "Password@123",
            "confirm_password": "Password@123",
        },
    )
    assert reg.status_code == 201, reg.text
    reg_token = reg.json()["access_token"]

    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {reg_token}"})
    assert me_resp.status_code == 200, me_resp.text
    assert me_resp.json()["email"] == "turso.analyst@securitywarden.io"

    login = client.post(
        "/api/auth/login",
        json={
            "email": "turso.analyst@securitywarden.io",
            "password": "Password@123",
        },
    )
    assert login.status_code == 200, login.text
    login_token = login.json()["access_token"]

    threats_resp = client.get(
        "/api/threats",
        headers={"Authorization": f"Bearer {login_token}"},
    )
    assert threats_resp.status_code == 200, threats_resp.text

    logs_resp = client.get(
        "/api/agent/logs",
        headers={"Authorization": f"Bearer {login_token}"},
    )
    assert logs_resp.status_code == 200, logs_resp.text

    logs_query_resp = client.get(
        "/api/agent/logs",
        params={"token": login_token},
    )
    assert logs_query_resp.status_code == 200, logs_query_resp.text

    health_resp = client.get("/api/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["db_backend"] == "turso"
