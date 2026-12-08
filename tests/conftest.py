"""Shared pytest fixtures providing isolated SQLite database and storage paths."""

import os
import sys

import pytest
from fastapi.testclient import TestClient

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Give every test function a clean SQLite DB, quarantine dir, delivery dir, and rate limiter."""
    db_file = tmp_path / "test_security_warden.db"
    q_dir = tmp_path / "quarantine"
    d_dir = tmp_path / "delivery"
    q_dir.mkdir(parents=True, exist_ok=True)
    d_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("TURSO_DATABASE_URL", "")
    monkeypatch.setenv("TURSO_AUTH_TOKEN", "")
    monkeypatch.setenv("QUARANTINE_DIR", str(q_dir))
    monkeypatch.setenv("DELIVERY_DIR", str(d_dir))
    monkeypatch.setenv("JWT_SECRET_KEY", "pytest-super-secret-jwt-signing-key-32-bytes")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("RATE_LIMIT_LOGIN_PER_MIN", "100")
    monkeypatch.setenv("RATE_LIMIT_ACCOUNT_PER_MIN", "100")
    monkeypatch.setenv("RATE_LIMIT_API_PER_MIN", "100")

    from backend.auth import rate_limiter
    from backend.database import init_db

    rate_limiter.reset()
    init_db()
    yield tmp_path
    rate_limiter.reset()


@pytest.fixture()
def client():
    from api.index import app

    return TestClient(app)


def register_analyst(client: TestClient, email: str = "analyst1@securitywarden.io", password: str = "Analyst@123", name: str = "Analyst One") -> dict:
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": name,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def login_admin(client: TestClient) -> dict:
    resp = client.post(
        "/api/auth/login",
        json={
            "email": os.getenv("ADMIN_EMAIL", "alex@securitywarden.io"),
            "password": os.getenv("ADMIN_INITIAL_PASSWORD", "Admin@123"),
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()
