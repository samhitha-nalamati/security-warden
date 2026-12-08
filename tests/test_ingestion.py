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
