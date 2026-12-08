"""Static/behavioral heuristics, high-entropy safety, and deterministic AI fallback tests."""

from backend.classifier_agent import deterministic_classify
from backend.database import get_db
from backend.detection_engine import run_behavioral_heuristics, run_static_heuristics
from backend.utils.entropy import calculate_shannon_entropy


def test_high_entropy_alone_does_not_force_malicious_verdict(client):
    # All 256 byte values evenly distributed -> entropy ~8.0, no malicious cues
    high_entropy_bytes = bytes(range(256)) * 16
    entropy = calculate_shannon_entropy(high_entropy_bytes)
    assert entropy > 7.2

    resp = client.post(
        "/api/proxy/ingest",
        files={"file": ("archive_blob.bin", high_entropy_bytes, "application/octet-stream")},
        data={"src_ip": "192.168.10.5", "dest_ip": "10.0.0.50"},
    )
    assert resp.status_code == 200
    case = resp.json()["case"]
    assert case["shannon_entropy"] > 7.2
    assert case["detection_status"] == "SAFE"
    assert case["file_state"] == "DELIVERED"


def test_disguised_mz_executable_as_pdf_flagged(client):
    payload = b"MZ\x90\x00" + b"A" * 200
    static_res = run_static_heuristics("invoice.pdf", payload)
    assert static_res["magic_mismatch"] is True
    assert static_res["static_score"] >= 35

    with get_db() as conn:
        dyn_res = run_behavioral_heuristics(conn, src_ip="10.20.30.40", data=payload)

    ai_res = deterministic_classify(
        filename="invoice.pdf",
        sha256="a" * 64,
        detection_trigger="Heuristic Anomaly",
        static_info=static_res,
        dynamic_info=dyn_res,
        is_suspicious_verdict=True,
    )
    assert ai_res.threat_type == "Disguised Executable"
    assert ai_res.mitre_attack_id == "T1036.008"
    assert ai_res.ai_source == "DETERMINISTIC_FALLBACK"


def test_suspicious_script_and_burst_detection(client):
    src_ip = "203.0.113.99"
    # Send 6 benign files within 60s to trigger >5 files/min burst anomaly on the 6th
    for idx in range(6):
        r = client.post(
            "/api/proxy/ingest",
            files={"file": (f"log_{idx}.txt", b"normal log line\n", "text/plain")},
            data={"src_ip": src_ip, "dest_ip": "10.0.0.50"},
        )
        assert r.status_code == 200
        last_case = r.json()["case"]

    assert last_case["dynamic_breakdown"]["observed_transfer_metadata"]["burst_detected"] is True
    assert last_case["detection_status"] in ("SUSPICIOUS", "MALICIOUS")
    assert last_case["file_state"] == "QUARANTINED"
