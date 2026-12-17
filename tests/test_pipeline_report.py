from engine import report_writer
from main import normalize_incident


def test_normalize_incident_adds_mitre_and_confidence():
    normalized = normalize_incident({
        "ip": "10.1.1.75",
        "rule": "SSH_BRUTE_FORCE",
        "count": 5,
        "severity": "HIGH",
    })

    assert normalized["source_ip"] == "10.1.1.75"
    assert normalized["severity"] == "HIGH"
    assert normalized["confidence"] == "high"
    assert normalized["signals"][0]["rule"] == "SSH_BRUTE_FORCE"
    assert normalized["signals"][0]["count"] == 5
    assert "T1110" in normalized["signals"][0]["mitre"]


def test_report_writer_creates_json(tmp_path, monkeypatch):
    monkeypatch.setattr(report_writer, "REPORT_DIR", str(tmp_path))

    alerts = [{
        "incident_id": "INC-12345678",
        "alert_time": 1700000000,
        "source_ip": "10.1.1.75",
        "severity": "HIGH",
        "confidence": "high",
        "signals": [{"rule": "SSH_BRUTE_FORCE", "count": 5, "mitre": "T1110 (Brute Force)"}],
    }]

    out_path = report_writer.write_alerts(alerts)
    assert out_path.endswith("latest_alerts.json")
    assert (tmp_path / "latest_alerts.json").exists()
