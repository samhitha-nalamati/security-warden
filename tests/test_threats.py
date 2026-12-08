"""Analyst threat decisions (APPROVE, REJECT, POSTPONE), password gates, and atomic state tests."""

import os

from backend.utils.hashing import EICAR_TEST_STRING
from tests.conftest import register_analyst


def _ingest_eicar(client, src_ip: str) -> str:
    r = client.post(
        "/api/proxy/ingest",
        files={"file": ("eicar.txt", EICAR_TEST_STRING, "text/plain")},
        data={"src_ip": src_ip, "dest_ip": "10.0.0.50"},
    )
    assert r.status_code == 200
    return r.json()["case"]["case_id"]


def test_approve_blocks_ip_purges_quarantine_and_prevents_redecision(client):
    analyst = register_analyst(client, email="decider1@securitywarden.io", password="Analyst@123")
    headers = {"Authorization": f"Bearer {analyst['access_token']}"}
    case_id = _ingest_eicar(client, "198.51.100.77")

    # Wrong password rejected without modifying state
    bad = client.post(
        f"/api/threats/{case_id}/decide",
        headers=headers,
        json={"decision": "APPROVE", "password": "WrongPassword!"},
    )
    assert bad.status_code == 401
    assert client.get(f"/api/threats/{case_id}", headers=headers).json()["case"]["decision_status"] == "PENDING"

    # Correct password approves -> blocks IP & purges quarantine file
    good = client.post(
        f"/api/threats/{case_id}/decide",
        headers=headers,
        json={"decision": "APPROVE", "password": "Analyst@123"},
    )
    assert good.status_code == 200
    updated = good.json()["case"]
    assert updated["decision_status"] == "APPROVED"
    assert updated["file_state"] == "PURGED"
    assert updated["verified_by_email"] == "decider1@securitywarden.io"
    assert len(os.listdir(os.getenv("QUARANTINE_DIR"))) == 0

    # Subsequent transfer from blocked IP returns HTTP 403
    blocked_upload = client.post(
        "/api/proxy/ingest",
        files={"file": ("clean.txt", b"safe text", "text/plain")},
        data={"src_ip": "198.51.100.77", "dest_ip": "10.0.0.50"},
    )
    assert blocked_upload.status_code == 403

    # Conflicting / duplicate decision on approved case is rejected (409)
    conflict = client.post(
        f"/api/threats/{case_id}/decide",
        headers=headers,
        json={"decision": "REJECT", "password": "Analyst@123"},
    )
    assert conflict.status_code == 409


def test_reject_whitelists_hash_and_delivers_file(client):
    analyst = register_analyst(client, email="decider2@securitywarden.io", password="Analyst@123")
    headers = {"Authorization": f"Bearer {analyst['access_token']}"}

    payload = b"import os, subprocess\nos.system('echo benign_admin_task')\nsubprocess.run(['whoami'])\n"
    r = client.post(
        "/api/proxy/ingest",
        files={"file": ("maintenance.py", payload, "text/x-python")},
        data={"src_ip": "10.50.0.10", "dest_ip": "10.0.0.50"},
    )
    assert r.status_code == 200
    assert r.json()["case"]["decision_status"] == "PENDING"
    case_id = r.json()["case"]["case_id"]

    rej = client.post(
        f"/api/threats/{case_id}/decide",
        headers=headers,
        json={"decision": "REJECT", "password": "Analyst@123"},
    )
    assert rej.status_code == 200
    case = rej.json()["case"]
    assert case["decision_status"] == "REJECTED_ALLOWED"
    assert case["file_state"] == "DELIVERED"

    # Re-uploading same payload now hits Known-Good SHA automatically
    r_again = client.post(
        "/api/proxy/ingest",
        files={"file": ("maintenance.py", payload, "text/x-python")},
        data={"src_ip": "10.50.0.10", "dest_ip": "10.0.0.50"},
    )
    assert r_again.status_code == 200
    assert r_again.json()["case"]["detection_trigger"] == "Known-Good SHA"
    assert r_again.json()["case"]["file_state"] == "DELIVERED"


def test_postpone_keeps_quarantine_and_allows_later_decision(client):
    analyst = register_analyst(client, email="decider3@securitywarden.io", password="Analyst@123")
    headers = {"Authorization": f"Bearer {analyst['access_token']}"}
    case_id = _ingest_eicar(client, "198.51.100.88")

    postpone = client.post(
        f"/api/threats/{case_id}/decide",
        headers=headers,
        json={"decision": "POSTPONE", "password": "Analyst@123"},
    )
    assert postpone.status_code == 200
    assert postpone.json()["case"]["decision_status"] == "POSTPONED"
    assert postpone.json()["case"]["file_state"] == "QUARANTINED"
    assert len(os.listdir(os.getenv("QUARANTINE_DIR"))) == 1

    # Can still approve later
    approve = client.post(
        f"/api/threats/{case_id}/decide",
        headers=headers,
        json={"decision": "APPROVE", "password": "Analyst@123"},
    )
    assert approve.status_code == 200
    assert approve.json()["case"]["decision_status"] == "APPROVED"
