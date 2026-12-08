"""Admin stats, File Explorer counts, Contact persistence, Analyst login history, and Chatbot tests."""

from backend.database import get_db
from backend.utils.hashing import EICAR_TEST_STRING, SAMPLE_SAFE_CONTENT
from tests.conftest import login_admin, register_analyst


def test_live_stats_file_counts_chatbot_contact_and_scoped_logins(client):
    analyst = register_analyst(client, email="reports.analyst@securitywarden.io", password="Analyst@123")
    analyst_headers = {"Authorization": f"Bearer {analyst['access_token']}"}
    admin = login_admin(client)
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}

    # Ingest 1 safe + 1 malicious
    client.post(
        "/api/proxy/ingest",
        files={"file": ("safe.txt", SAMPLE_SAFE_CONTENT, "text/plain")},
        data={"src_ip": "10.0.0.10", "dest_ip": "10.0.0.50"},
    )
    client.post(
        "/api/proxy/ingest",
        files={"file": ("eicar.txt", EICAR_TEST_STRING, "text/plain")},
        data={"src_ip": "198.51.100.250", "dest_ip": "10.0.0.50"},
    )

    # Admin stats reflect exact DB totals
    stats = client.get("/api/admin/stats", headers=admin_headers).json()
    assert stats["kpis"]["total_files_inspected"] == 2
    assert stats["kpis"]["total_threats_detected"] == 1
    assert stats["kpis"]["active_security_analysts"] == 1

    # File explorer stats match
    fstats = client.get("/api/files/stats", headers=analyst_headers).json()
    assert fstats["all"] == 2
    assert fstats["suspicious"] == 1
    assert fstats["safe"] == 1
    assert fstats["blocked_quarantined"] == 1

    # Chatbot answers from live DB context without Groq key
    chat = client.post(
        "/api/chat",
        headers=analyst_headers,
        json={"message": "How many threats have been detected?"},
    )
    assert chat.status_code == 200
    assert chat.json()["ai_source"] == "DETERMINISTIC_FALLBACK"
    assert "2" in chat.json()["reply"]
    assert "1" in chat.json()["reply"]

    # Contact inquiry persists honestly
    contact = client.post(
        "/api/contact",
        json={
            "full_name": "SOC Evaluator",
            "email": "eval@example.com",
            "subject": "Verification Test",
            "message": "Testing contact inquiry persistence in SQLite.",
        },
    )
    assert contact.status_code == 201
    assert contact.json()["status"] == "RECORDED"

    with get_db() as conn:
        cnt = conn.execute("SELECT COUNT(*) AS c FROM contact_inquiries").fetchone()["c"]
        assert cnt == 1

    # Analyst my-logins only returns that analyst's logins (never admin's)
    my_logins = client.get("/api/analyst/my-logins", headers=analyst_headers).json()
    assert my_logins["analyst_email"] == "reports.analyst@securitywarden.io"
    assert all(
        item["user_email"] == "reports.analyst@securitywarden.io"
        for item in my_logins["items"]
    )
