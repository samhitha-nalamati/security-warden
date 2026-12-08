"""Admin firewall unblock tests with password verification and historical audit preservation."""

import os

from backend.utils.hashing import EICAR_TEST_STRING
from tests.conftest import login_admin, register_analyst


def test_admin_unblock_requires_password_and_preserves_history(client):
    analyst = register_analyst(client, email="fw.analyst@securitywarden.io", password="Analyst@123")
    analyst_headers = {"Authorization": f"Bearer {analyst['access_token']}"}
    admin = login_admin(client)
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}
    admin_pw = os.getenv("ADMIN_INITIAL_PASSWORD", "Admin@123")

    ing = client.post(
        "/api/proxy/ingest",
        files={"file": ("eicar.txt", EICAR_TEST_STRING, "text/plain")},
        data={"src_ip": "198.51.100.123", "dest_ip": "10.0.0.50"},
    )
    case_id = ing.json()["case"]["case_id"]

    client.post(
        f"/api/threats/{case_id}/decide",
        headers=analyst_headers,
        json={"decision": "APPROVE", "password": "Analyst@123"},
    )

    # Wrong admin password rejected
    bad_unblock = client.post(
        "/api/admin/firewall/unblock",
        headers=admin_headers,
        json={"ip_address": "198.51.100.123", "admin_password": "WrongPassword!"},
    )
    assert bad_unblock.status_code == 401

    # Correct admin password soft-unblocks
    good_unblock = client.post(
        "/api/admin/firewall/unblock",
        headers=admin_headers,
        json={"ip_address": "198.51.100.123", "admin_password": admin_pw},
    )
    assert good_unblock.status_code == 200

    # Historical record preserved with is_active=0 and unblocked_by_email
    fw_list = client.get("/api/admin/firewall/blocked", headers=admin_headers).json()["blocked_ips"]
    assert len(fw_list) == 1
    assert fw_list[0]["ip_address"] == "198.51.100.123"
    assert fw_list[0]["is_active"] == 0
    assert fw_list[0]["unblocked_by_email"] == admin["user"]["email"]

    # IP can now upload again
    retry = client.post(
        "/api/proxy/ingest",
        files={"file": ("clean.txt", b"safe text", "text/plain")},
        data={"src_ip": "198.51.100.123", "dest_ip": "10.0.0.50"},
    )
    assert retry.status_code == 200
