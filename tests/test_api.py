"""API endpoint tests."""
import pytest
from fastapi.testclient import TestClient
from src.api import app

client = TestClient(app)


def test_health_endpoint():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_triage_endpoint_ssh():
    payload = {
        "alert_data": {
            "alert_type": "ssh_brute_force",
            "source_ip": "185.220.101.47",
            "failed_attempts": 200,
        }
    }
    r = client.post("/api/triage", json=payload)
    assert r.status_code == 200
    data = r.json()
    assert data["severity"] in ("Critical", "High", "Medium", "Low")
    assert "summary" in data
    assert "remediation_steps" in data
    assert len(data["remediation_steps"]) > 0


def test_triage_endpoint_invalid_json():
    r = client.post("/api/triage", content="not-json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422


def test_triage_endpoint_malware():
    payload = {
        "alert_data": {
            "alert_type": "malware_hash",
            "file_hash": "44d88612fea8a8f36de82e1278abb02f",
        }
    }
    r = client.post("/api/triage", json=payload)
    assert r.status_code == 200
    assert r.json()["severity"] == "Critical"


def test_list_samples():
    r = client.get("/api/samples")
    assert r.status_code == 200
    assert "samples" in r.json()
    assert len(r.json()["samples"]) >= 5


def test_get_sample_ssh():
    r = client.get("/api/samples/ssh_brute_force.json")
    assert r.status_code == 200
    data = r.json()
    assert data["alert_type"] == "ssh_brute_force"


def test_get_sample_not_found():
    r = client.get("/api/samples/doesnotexist.json")
    assert r.status_code == 404


def test_ui_serves_html():
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "SOC Triage" in r.text
