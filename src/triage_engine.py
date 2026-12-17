"""Core triage orchestrator."""
import uuid
from datetime import datetime, timezone
from .models import RawAlert, TriageReport
from .enrichment import collect_indicators
from .classifier import classify_severity, get_mitre_tactics, get_remediation_steps
from .llm_summarizer import generate_summary


def triage_alert(alert_data: dict) -> TriageReport:
    alert_id = alert_data.get("alert_id") or f"TKT-{uuid.uuid4().hex[:8].upper()}"
    alert_type = alert_data.get("alert_type", "generic")
    failed_attempts = int(alert_data.get("failed_attempts", 0))

    indicators = collect_indicators(alert_data)
    severity = classify_severity(alert_type, indicators, failed_attempts)
    mitre = get_mitre_tactics(alert_type)
    remediation = get_remediation_steps(alert_type)
    summary, provider = generate_summary(alert_data, severity, indicators)

    confidence = 90 if any(i.reputation == "malicious" for i in indicators) else 75

    return TriageReport(
        alert_id=alert_id,
        alert_type=alert_type,
        severity=severity,
        summary=summary,
        indicators=indicators,
        mitre_tactics=mitre,
        remediation_steps=remediation,
        analyst_notes=f"Automated triage completed at {datetime.now(timezone.utc).isoformat()}",
        confidence=confidence,
        llm_provider=provider,
    )
