"""Tests for the sqlite3.Row-compatible Turso Cloud SQLite wrapper and config resolution."""

import sqlite3
import sys
import types

from backend.database import (
    TursoConnectionWrapper,
    TursoRow,
    connect_db,
    get_db,
    get_turso_replica_path,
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


def test_turso_wrapper_executes_syncs_on_open_and_commit(tmp_path, monkeypatch):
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

    def fake_connect(*, database: str, sync_url: str, auth_token: str):
        captured_connect_args["database"] = database
        captured_connect_args["sync_url"] = sync_url
        captured_connect_args["auth_token"] = auth_token
        raw = sqlite3.connect(str(backing_file), check_same_thread=False)
        # Note: deliberately NO row_factory so raw tuples are returned like libsql_experimental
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
        assert sync_calls == ["sync"]  # Pulled remote state on open
        conn.executescript("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);")
        assert sync_calls == ["sync", "sync"]  # executescript() synced immediately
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

    # commit() inside get_db() synced remote state on exit
    assert sync_calls == ["sync", "sync", "sync"]

    # with connect_db() as conn: also syncs via __exit__
    with connect_db() as ctx_conn:
        ctx_conn.execute("INSERT INTO items (name) VALUES (?)", ("ctx_item",))
    assert sync_calls == ["sync", "sync", "sync", "sync", "sync"]

    # Verify init_db() succeeds end-to-end against mocked Turso replica
    from backend.database import init_db
    init_db()
    with connect_db() as check_conn:
        admin_row = check_conn.execute(
            "SELECT email, role FROM users WHERE role = 'ADMIN'"
        ).fetchone()
        assert admin_row is not None
        assert admin_row["email"] == "alex@securitywarden.io"
    assert captured_connect_args == {
        "database": "/tmp/security_warden_replica.db",
        "sync_url": "libsql://security-warden-demo.turso.io",
        "auth_token": "fake-turso-jwt-token",
    }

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
        row = conn.execute("SELECT id, email, role FROM users WHERE email = ?", ("alex@securitywarden.io",)).fetchone()
        assert row is not None
        assert row["email"] == "alex@securitywarden.io"
        assert row[2] == "ADMIN"
        assert dict(row)["role"] == "ADMIN"
    finally:
        conn.close()
