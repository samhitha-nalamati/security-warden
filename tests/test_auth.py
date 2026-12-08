"""Authentication, password policy, login audit logging, and logout revocation tests."""

from backend.database import get_db
from tests.conftest import login_admin, register_analyst


def test_register_always_assigns_security_analyst_and_ignores_extra_role(client):
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "Jane Doe",
            "email": "jane@securitywarden.io",
            "password": "StrongPassword@1",
            "confirm_password": "StrongPassword@1",
            "role": "ADMIN",  # Must be ignored by schema/backend
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["user"]["role"] == "SECURITY_ANALYST"
    assert "access_token" in data


def test_register_rejects_weak_password_and_duplicate_email(client):
    weak = client.post(
        "/api/auth/register",
        json={
            "full_name": "Weak User",
            "email": "weak@securitywarden.io",
            "password": "password",
            "confirm_password": "password",
        },
    )
    assert weak.status_code == 400

    register_analyst(client, email="dup@securitywarden.io")
    dup = client.post(
        "/api/auth/register",
        json={
            "full_name": "Dup User",
            "email": "dup@securitywarden.io",
            "password": "StrongPassword@1",
            "confirm_password": "StrongPassword@1",
        },
    )
    assert dup.status_code == 409


def test_login_records_success_and_failure_without_secrets(client):
    register_analyst(client, email="audit.test@securitywarden.io", password="Analyst@123")
    bad_pw = "WrongSecret!999"
    bad_resp = client.post(
        "/api/auth/login",
        json={"email": "audit.test@securitywarden.io", "password": bad_pw},
    )
    assert bad_resp.status_code == 401

    good_resp = client.post(
        "/api/auth/login",
        json={"email": "audit.test@securitywarden.io", "password": "Analyst@123"},
    )
    assert good_resp.status_code == 200

    with get_db() as conn:
        logs = conn.execute("SELECT * FROM login_logs ORDER BY id ASC").fetchall()
        assert len(logs) >= 2
        statuses = [r["status"] for r in logs]
        assert "FAILED" in statuses
        assert "SUCCESS" in statuses
        for row in logs:
            row_str = str(dict(row))
            assert bad_pw not in row_str
            assert "Analyst@123" not in row_str


def test_logout_revokes_jwt_token(client):
    auth = login_admin(client)
    token = auth["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me_before = client.get("/api/auth/me", headers=headers)
    assert me_before.status_code == 200

    logout_resp = client.post("/api/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    me_after = client.get("/api/auth/me", headers=headers)
    assert me_after.status_code == 401


def test_jwt_secret_env_alias_and_cross_container_db_fallback(client, monkeypatch):
    from backend import auth as auth_mod

    # 1. JWT_SECRET alias works when JWT_SECRET_KEY is empty
    monkeypatch.setenv("JWT_SECRET_KEY", "")
    monkeypatch.setenv("JWT_SECRET", "alias-secret-from-vercel-env-at-least-32-chars")
    admin = login_admin(client)
    res_alias = client.get(
        "/api/admin/users",
        headers={"Authorization": f"Bearer {admin['access_token']}"},
    )
    assert res_alias.status_code == 200

    # 2. When neither JWT_SECRET_KEY nor JWT_SECRET is set, DB-backed fallback persists across containers
    monkeypatch.setenv("JWT_SECRET", "")
    auth_mod._DB_FALLBACK_CACHE.clear()
    admin_no_env = login_admin(client)

    # Simulate fresh serverless container with empty in-memory cache
    auth_mod._DB_FALLBACK_CACHE.clear()
    res_admin = client.get(
        "/api/admin/users",
        headers={"Authorization": f"Bearer {admin_no_env['access_token']}"},
    )
    assert res_admin.status_code == 200

    # 3. X-Forwarded-Authorization fallback also preserves Bearer tokens
    res_forwarded = client.get(
        "/api/threats",
        headers={"X-Forwarded-Authorization": f"Bearer {admin_no_env['access_token']}"},
    )
    assert res_forwarded.status_code == 200

    # 4. X-Auth-Token and ?token= query param fallbacks work on /api/auth/me and /api/agent/logs
    res_x_auth = client.get(
        "/api/auth/me",
        headers={"X-Auth-Token": admin_no_env["access_token"]},
    )
    assert res_x_auth.status_code == 200

    res_query_token = client.get(
        "/api/agent/logs",
        params={"token": admin_no_env["access_token"]},
    )
    assert res_query_token.status_code == 200
