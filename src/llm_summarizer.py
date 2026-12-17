"""LLM-powered plain-English incident summarizer.

Falls back to deterministic template if no API key is configured.
Supports: Anthropic Claude, OpenAI GPT-4o.
"""
import os
import json
from typing import Optional
from .models import TriageReport, Severity


def _mock_summary(alert: dict, severity: Severity, indicators: list) -> str:
    atype = alert.get("alert_type", "unknown")
    src = alert.get("source_ip", "unknown source")
    indicator_summary = ""
    malicious = [i for i in indicators if i.get("reputation") == "malicious"]
    if malicious:
        indicator_summary = f" Threat intelligence flagged {len(malicious)} malicious indicator(s): {', '.join(i['indicator'] for i in malicious)}."

    summaries = {
        "ssh_brute_force": (
            f"A {severity.value}-severity brute-force attack was detected originating from {src}. "
            f"The attacker attempted repeated SSH logins against the target host with {alert.get('failed_attempts', 'multiple')} failed attempts.{indicator_summary} "
            "This pattern is consistent with automated credential stuffing or dictionary attacks. "
            "Immediate IP block and SSH hardening are recommended."
        ),
        "dns_suspicious": (
            f"A {severity.value}-severity suspicious DNS query was observed targeting a potentially malicious domain ({alert.get('domain', 'unknown')}). "
            f"The query originated from {src}.{indicator_summary} "
            "This may indicate C2 beaconing, DNS tunneling, or malware callback activity. "
            "DNS blocking and endpoint investigation are recommended."
        ),
        "privilege_escalation": (
            f"A {severity.value}-severity privilege escalation attempt was detected on the target host. "
            f"User '{alert.get('username', 'unknown')}' executed command: `{alert.get('command', 'N/A')}` via process '{alert.get('process', 'N/A')}'.{indicator_summary} "
            "This technique maps to MITRE ATT&CK T1548. Immediate host isolation and credential rotation are required."
        ),
        "malware_hash": (
            f"A {severity.value}-severity malware detection was triggered for file hash {alert.get('file_hash', 'unknown')}.{indicator_summary} "
            "The file has been identified as a known malicious artifact. "
            "Endpoint isolation, full forensic collection, and fleet-wide hash hunt are required immediately."
        ),
        "port_scan": (
            f"A {severity.value}-severity port scan was detected from {src} targeting {alert.get('destination_ip', 'the network')}.{indicator_summary} "
            "Active network reconnaissance indicates pre-attack enumeration. "
            "Block the source and review exposed service inventory."
        ),
    }
    return summaries.get(atype, (
        f"A {severity.value}-severity security alert of type '{atype}' was detected. "
        f"Source: {src}.{indicator_summary} Manual investigation recommended."
    ))


def _anthropic_summary(alert: dict, severity: str, indicators: list, analyst_notes: str) -> Optional[str]:
    try:
        import anthropic
        api_key = os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            return None
        client = anthropic.Anthropic(api_key=api_key)
        prompt = (
            f"You are a senior SOC analyst. Summarize this security alert in 3-4 sentences of plain English "
            f"for a Tier 1 analyst. Be concise, specific, and actionable.\n\n"
            f"Alert data: {json.dumps(alert, indent=2)}\n"
            f"Severity: {severity}\n"
            f"Enriched indicators: {json.dumps(indicators, indent=2)}"
        )
        message = client.messages.create(
            model=os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5"),
            max_tokens=300,
            messages=[{"role": "user", "content": prompt}],
        )
        return message.content[0].text
    except Exception:
        return None


def _openai_summary(alert: dict, severity: str, indicators: list) -> Optional[str]:
    try:
        import openai
        api_key = os.getenv("OPENAI_API_KEY")
        if not api_key:
            return None
        client = openai.OpenAI(api_key=api_key)
        prompt = (
            f"You are a senior SOC analyst. Summarize this security alert in 3-4 sentences of plain English.\n\n"
            f"Alert: {json.dumps(alert, indent=2)}\nSeverity: {severity}\n"
            f"Indicators: {json.dumps(indicators, indent=2)}"
        )
        resp = client.chat.completions.create(
            model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300,
        )
        return resp.choices[0].message.content
    except Exception:
        return None


def generate_summary(alert: dict, severity: Severity, indicators: list) -> tuple[str, str]:
    """Returns (summary_text, provider_name)."""
    indicator_dicts = [i.model_dump() if hasattr(i, "model_dump") else i for i in indicators]

    if os.getenv("ANTHROPIC_API_KEY"):
        result = _anthropic_summary(alert, severity.value, indicator_dicts, "")
        if result:
            return result, "claude"

    if os.getenv("OPENAI_API_KEY"):
        result = _openai_summary(alert, severity.value, indicator_dicts)
        if result:
            return result, "openai"

    return _mock_summary(alert, severity, indicator_dicts), "mock"
