"""Strict backend RBAC enforcement tests."""

import os

from tests.conftest import login_admin, register_analyst


def test_analyst_rejected_from_all_admin_endpoints(client):
    analyst = register_analyst(client, email="rbac.analyst@securitywarden.io")
    headers = {"Authorization": f"Bearer {analyst['access_token']}"}

    assert client.get("/api/admin/stats", headers=headers).status_code == 403
    assert client.get("/api/admin/users", headers=headers).status_code == 403
    assert client.post(
        "/api/admin/users",
        headers=headers,
        json={"email": "x@y.com", "password": "StrongPassword@1", "admin_password": "x"},
    ).status_code == 403
    assert client.request(
        "DELETE",
        "/api/admin/users/1",
        headers=headers,
        json={"admin_password": "x"},
    ).status_code == 403
    assert client.get("/api/admin/logins", headers=headers).status_code == 403
    assert client.get("/api/admin/firewall/blocked", headers=headers).status_code == 403
    assert client.post(
        "/api/admin/firewall/unblock",
        headers=headers,
        json={"ip_address": "1.2.3.4", "admin_password": "x"},
    ).status_code == 403


def test_admin_cannot_access_analyst_decision_or_my_logins(client):
    admin = login_admin(client)
    headers = {"Authorization": f"Bearer {admin['access_token']}"}

    assert client.get("/api/analyst/my-logins", headers=headers).status_code == 403
    assert client.post(
        "/api/threats/CASE-NONEXISTENT/decide",
        headers=headers,
        json={"decision": "APPROVE", "password": os.getenv("ADMIN_INITIAL_PASSWORD", "Admin@123")},
    ).status_code == 403


def test_admin_user_creation_and_deletion_require_password_and_protect_seeded_admin(client):
    admin = login_admin(client)
    headers = {"Authorization": f"Bearer {admin['access_token']}"}
    admin_pw = os.getenv("ADMIN_INITIAL_PASSWORD", "Admin@123")

    # Wrong admin password rejected
    bad_create = client.post(
        "/api/admin/users",
        headers=headers,
        json={
            "email": "created.analyst@securitywarden.io",
            "password": "StrongPassword@1",
            "admin_password": "WrongAdminPassword!",
        },
    )
    assert bad_create.status_code == 401

    # Valid admin password creates analyst
    good_create = client.post(
        "/api/admin/users",
        headers=headers,
        json={
            "email": "created.analyst@securitywarden.io",
            "password": "StrongPassword@1",
            "admin_password": admin_pw,
        },
    )
    assert good_create.status_code == 201
    created_id = good_create.json()["user"]["id"]

    # Seeded admin (id=1) cannot be deleted
    del_admin = client.request(
        "DELETE",
        f"/api/admin/users/{admin['user']['id']}",
        headers=headers,
        json={"admin_password": admin_pw},
    )
    assert del_admin.status_code == 403

    # Wrong admin password cannot delete analyst
    bad_del = client.request(
        "DELETE",
        f"/api/admin/users/{created_id}",
        headers=headers,
        json={"admin_password": "WrongPassword!"},
    )
    assert bad_del.status_code == 401

    # Correct admin password deletes analyst
    good_del = client.request(
        "DELETE",
        f"/api/admin/users/{created_id}",
        headers=headers,
        json={"admin_password": admin_pw},
    )
    assert good_del.status_code == 200
