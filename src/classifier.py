"""Rule-based severity classifier + MITRE ATT&CK tactic mapper."""
from .models import Severity, AlertType, RawAlert, IndicatorEnrichment
from typing import List


_MITRE_MAP = {
    "ssh_brute_force":       ["T1110 – Brute Force", "T1021.004 – SSH Remote Services"],
    "dns_suspicious":        ["T1071.004 – DNS Application Layer Protocol", "T1568 – Dynamic Resolution"],
    "privilege_escalation":  ["T1548 – Abuse Elevation Control Mechanism", "T1078 – Valid Accounts"],
    "malware_hash":          ["T1059 – Command and Scripting Interpreter", "T1105 – Ingress Tool Transfer"],
    "port_scan":             ["T1046 – Network Service Discovery", "T1595 – Active Scanning"],
    "generic":               ["T1190 – Exploit Public-Facing Application"],
}

_REMEDIATION_MAP = {
    "ssh_brute_force": [
        "Block source IP at perimeter firewall immediately.",
        "Enforce SSH key-based authentication; disable password auth.",
        "Rate-limit SSH connections (e.g., fail2ban with 5 max retries).",
        "Alert on >10 failed logins/min via SIEM rule.",
        "Review /var/log/auth.log for successful logins from same IP.",
        "Consider geo-blocking if source country is not expected.",
    ],
    "dns_suspicious": [
        "Block the queried domain at DNS resolver (Umbrella / Pi-hole).",
        "Capture and inspect DNS traffic for data exfiltration patterns.",
        "Check all endpoints querying the domain — lateral spread likely.",
        "Enable DNS query logging and forward to SIEM.",
        "Investigate parent process making DNS request.",
        "Submit domain to threat-intel feeds for community IOC sharing.",
    ],
    "privilege_escalation": [
        "Kill the offending process immediately and isolate the host.",
        "Rotate credentials for the affected user account.",
        "Audit sudoers file and privileged group membership.",
        "Review recent cron jobs, SUID binaries, and kernel exploits.",
        "Enable auditd rules for execve, setuid, and capability changes.",
        "Trigger IR runbook P1 — assumed compromise until cleared.",
    ],
    "malware_hash": [
        "Quarantine the file and isolate the endpoint from the network.",
        "Submit hash to VirusTotal/MalwareBazaar for full analysis.",
        "Scan all hosts for the same hash (EDR wide-query).",
        "Collect memory dump and disk image for forensics.",
        "Block hash in EDR/AV policy across the fleet.",
        "Identify patient-zero and infection vector.",
    ],
    "port_scan": [
        "Block scanner IP at firewall; log for 72h correlation.",
        "Review what services responded — minimize attack surface.",
        "Enable IDS signature for SYN-scan and ACK-scan patterns.",
        "Check if scan preceded a successful intrusion attempt.",
        "Harden exposed services or move behind VPN.",
    ],
    "generic": [
        "Investigate the alert source and correlate with other logs.",
        "Determine if this is part of a larger campaign.",
        "Escalate to Tier 2 analyst if context is unclear.",
        "Document findings in the ticket system.",
    ],
}


def classify_severity(alert_type: str, indicators: List[IndicatorEnrichment], failed_attempts: int = 0) -> Severity:
    malicious_count = sum(1 for i in indicators if i.reputation == "malicious")
    suspicious_count = sum(1 for i in indicators if i.reputation == "suspicious")

    if alert_type == "privilege_escalation":
        return Severity.CRITICAL
    if alert_type == "malware_hash" and malicious_count > 0:
        return Severity.CRITICAL
    if malicious_count >= 2:
        return Severity.CRITICAL
    if malicious_count == 1:
        return Severity.HIGH
    if alert_type == "ssh_brute_force":
        if failed_attempts >= 100:
            return Severity.HIGH
        if failed_attempts >= 20:
            return Severity.MEDIUM
        return Severity.LOW
    if alert_type == "dns_suspicious" and suspicious_count > 0:
        return Severity.HIGH
    if suspicious_count >= 1:
        return Severity.MEDIUM
    return Severity.LOW


def get_mitre_tactics(alert_type: str) -> List[str]:
    return _MITRE_MAP.get(alert_type, _MITRE_MAP["generic"])


def get_remediation_steps(alert_type: str) -> List[str]:
    return _REMEDIATION_MAP.get(alert_type, _REMEDIATION_MAP["generic"])
