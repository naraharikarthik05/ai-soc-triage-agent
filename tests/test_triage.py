"""Unit tests for the SOC triage engine."""
import pytest
from src.triage_engine import triage_alert
from src.enrichment import enrich_indicator
from src.classifier import classify_severity, get_mitre_tactics
from src.models import Severity, IndicatorEnrichment


# ── Enrichment ─────────────────────────────────────────────────────────────

def test_enrich_malicious_ip():
    result = enrich_indicator("185.220.101.47")
    assert result.indicator_type == "ip"
    assert result.reputation == "malicious"
    assert "tor-exit" in result.tags or "brute-force" in result.tags


def test_enrich_clean_ip():
    result = enrich_indicator("10.0.0.1")
    assert result.reputation == "clean"
    assert result.country == "Internal"


def test_enrich_malicious_domain():
    result = enrich_indicator("malware-c2.xyz")
    assert result.indicator_type == "domain"
    assert result.reputation == "malicious"


def test_enrich_malicious_hash():
    result = enrich_indicator("44d88612fea8a8f36de82e1278abb02f")
    assert result.indicator_type == "hash"
    assert result.reputation == "malicious"


def test_enrich_unknown_ip():
    result = enrich_indicator("1.2.3.4")
    assert result.reputation == "unknown"


# ── Classifier ─────────────────────────────────────────────────────────────

def test_classify_privilege_escalation_is_critical():
    indicators = []
    sev = classify_severity("privilege_escalation", indicators, 0)
    assert sev == Severity.CRITICAL


def test_classify_malware_malicious_is_critical():
    indicators = [IndicatorEnrichment(indicator="44d88612fea8a8f36de82e1278abb02f", indicator_type="hash", reputation="malicious")]
    sev = classify_severity("malware_hash", indicators, 0)
    assert sev == Severity.CRITICAL


def test_classify_ssh_high_attempts():
    indicators = []
    sev = classify_severity("ssh_brute_force", indicators, 150)
    assert sev == Severity.HIGH


def test_classify_ssh_low_attempts():
    indicators = []
    sev = classify_severity("ssh_brute_force", indicators, 3)
    assert sev == Severity.LOW


def test_classify_malicious_indicator_raises_severity():
    indicators = [IndicatorEnrichment(indicator="185.220.101.47", indicator_type="ip", reputation="malicious")]
    sev = classify_severity("ssh_brute_force", indicators, 5)
    assert sev == Severity.HIGH


def test_mitre_tactics_ssh():
    tactics = get_mitre_tactics("ssh_brute_force")
    assert any("T1110" in t for t in tactics)


def test_mitre_tactics_dns():
    tactics = get_mitre_tactics("dns_suspicious")
    assert any("T1071" in t for t in tactics)


# ── Triage Engine (integration) ────────────────────────────────────────────

def test_triage_ssh_alert():
    alert = {
        "alert_type": "ssh_brute_force",
        "source_ip": "185.220.101.47",
        "destination_ip": "10.0.0.1",
        "failed_attempts": 487,
    }
    report = triage_alert(alert)
    assert report.severity == Severity.HIGH
    assert report.alert_id is not None
    assert len(report.remediation_steps) > 0
    assert len(report.mitre_tactics) > 0
    assert report.summary != ""
    assert report.confidence > 0


def test_triage_privilege_escalation():
    alert = {
        "alert_type": "privilege_escalation",
        "source_ip": "192.168.1.105",
        "username": "jsmith",
        "command": "sudo /bin/bash",
    }
    report = triage_alert(alert)
    assert report.severity == Severity.CRITICAL
    assert any("T1548" in t for t in report.mitre_tactics)


def test_triage_malware_hash():
    alert = {
        "alert_type": "malware_hash",
        "file_hash": "44d88612fea8a8f36de82e1278abb02f",
    }
    report = triage_alert(alert)
    assert report.severity == Severity.CRITICAL


def test_triage_generates_ticket_id():
    alert = {"alert_type": "port_scan", "source_ip": "45.33.32.156"}
    report = triage_alert(alert)
    assert report.alert_id.startswith("TKT-") or len(report.alert_id) > 0


def test_triage_uses_provided_alert_id():
    alert = {"alert_id": "CUSTOM-999", "alert_type": "generic"}
    report = triage_alert(alert)
    assert report.alert_id == "CUSTOM-999"


def test_triage_dns_alert():
    alert = {
        "alert_type": "dns_suspicious",
        "source_ip": "192.168.1.105",
        "domain": "evildns.ru",
    }
    report = triage_alert(alert)
    assert report.severity in (Severity.HIGH, Severity.CRITICAL)
    assert report.llm_provider == "mock"
