"""Proxy ingestion, EICAR known-bad detection, known-good delivery, and idempotency tests."""

import os

from backend.utils.hashing import EICAR_SHA256, EICAR_TEST_STRING, SAMPLE_SAFE_CONTENT


def test_known_good_file_delivers_automatically(client):
    resp = client.post(
        "/api/proxy/ingest",
        files={"file": ("config.txt", SAMPLE_SAFE_CONTENT, "text/plain")},
        data={"src_ip": "10.1.1.10", "dest_ip": "10.0.0.50"},
    )
    assert resp.status_code == 200
    case = resp.json()["case"]
    assert case["detection_trigger"] == "Known-Good SHA"
    assert case["detection_status"] == "SAFE"
    assert case["file_state"] == "DELIVERED"
    assert case["decision_status"] == "AUTO_DELIVERED"

    delivery_dir = os.getenv("DELIVERY_DIR")
    assert any(case["case_id"] in name for name in os.listdir(delivery_dir))


def test_eicar_known_bad_quarantines_with_100_confidence_critical(client):
    resp = client.post(
        "/api/proxy/ingest",
        files={"file": ("../../evil/eicar.com.txt", EICAR_TEST_STRING, "text/plain")},
        data={"src_ip": "198.51.100.200", "dest_ip": "10.0.0.50"},
    )
    assert resp.status_code == 200
    case = resp.json()["case"]
    assert case["sha256"] == EICAR_SHA256
    assert case["filename"] == "eicar.com.txt"  # Path components stripped
    assert case["detection_trigger"] == "Known-Bad SHA"
    assert case["detection_status"] == "MALICIOUS"
    assert case["severity"] == "CRITICAL"
    assert case["confidence_score"] == 100
    assert case["file_state"] == "QUARANTINED"
    assert case["decision_status"] == "PENDING"

    quarantine_dir = os.getenv("QUARANTINE_DIR")
    assert len(os.listdir(quarantine_dir)) == 1


def test_ingestion_idempotency_and_denylist_validation(client):
    idem_key = "idem-test-key-001"
    r1 = client.post(
        "/api/proxy/ingest",
        files={"file": ("doc.txt", b"hello world", "text/plain")},
        data={"src_ip": "10.1.1.15", "dest_ip": "10.0.0.50"},
        headers={"X-Idempotency-Key": idem_key},
    )
    r2 = client.post(
        "/api/proxy/ingest",
        files={"file": ("doc.txt", b"hello world", "text/plain")},
        data={"src_ip": "10.1.1.15", "dest_ip": "10.0.0.50"},
        headers={"X-Idempotency-Key": idem_key},
    )
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["case"]["case_id"] == r2.json()["case"]["case_id"]
    assert r2.json()["idempotent_replay"] is True

    denied = client.post(
        "/api/proxy/ingest",
        files={"file": ("disk.iso", b"ISO9660", "application/octet-stream")},
        data={"src_ip": "10.1.1.15", "dest_ip": "10.0.0.50"},
    )
    assert denied.status_code == 400


def test_receiver_inbox_shows_only_safe_files_and_blocks_quarantined_downloads(client):
    from tests.conftest import register_analyst

    dest_ip = "192.168.1.99"

    # 1. Safe known-good file -> visible in inbox & downloadable
    safe_resp = client.post(
        "/api/proxy/ingest",
        files={"file": ("safe_report.txt", SAMPLE_SAFE_CONTENT, "text/plain")},
        data={"src_ip": "192.168.1.10", "dest_ip": dest_ip},
    )
    assert safe_resp.status_code == 200
    safe_case = safe_resp.json()["case"]

    # 2. Malicious EICAR file -> invisible in inbox & 403 on direct download
    bad_resp = client.post(
        "/api/proxy/ingest",
        files={"file": ("eicar.txt", EICAR_TEST_STRING, "text/plain")},
        data={"src_ip": "192.168.1.20", "dest_ip": dest_ip},
    )
    assert bad_resp.status_code == 200
    bad_case = bad_resp.json()["case"]

    # 3. Suspicious script -> initially invisible, then visible once Analyst REJECTS (marks safe)
    script_payload = b"import os, subprocess\nos.system('echo ok')\nsubprocess.run(['date'])\n"
    sus_resp = client.post(
        "/api/proxy/ingest",
        files={"file": ("maint_script.py", script_payload, "text/x-python")},
        data={"src_ip": "192.168.1.30", "dest_ip": dest_ip},
    )
    assert sus_resp.status_code == 200
    sus_case = sus_resp.json()["case"]

    inbox_before = client.get("/api/proxy/inbox", params={"dest_ip": dest_ip})
    assert inbox_before.status_code == 200
    filenames_before = [f["filename"] for f in inbox_before.json()["files"]]
    assert filenames_before == ["safe_report.txt"]

    # Direct download of quarantined EICAR returns 403
    dl_bad = client.get(f"/api/proxy/inbox/{bad_case['id']}/download")
    assert dl_bad.status_code == 403

    # Direct download of safe file returns 200 with exact bytes
    dl_safe = client.get(f"/api/proxy/inbox/{safe_case['id']}/download")
    assert dl_safe.status_code == 200
    assert dl_safe.content == SAMPLE_SAFE_CONTENT

    # Analyst rejects (marks safe) the maintenance script -> now visible & downloadable
    analyst = register_analyst(client, email="inbox.analyst@securitywarden.io", password="Analyst@123")
    rej = client.post(
        f"/api/threats/{sus_case['case_id']}/decide",
        headers={"Authorization": f"Bearer {analyst['access_token']}"},
        json={"decision": "REJECT", "password": "Analyst@123"},
    )
    assert rej.status_code == 200

    inbox_after = client.get("/api/proxy/inbox", params={"dest_ip": dest_ip})
    filenames_after = [f["filename"] for f in inbox_after.json()["files"]]
    assert filenames_after == ["maint_script.py", "safe_report.txt"]

    dl_sus = client.get(f"/api/proxy/inbox/{sus_case['id']}/download")
    assert dl_sus.status_code == 200
    assert dl_sus.content == script_payload
