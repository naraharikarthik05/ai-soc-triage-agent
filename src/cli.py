#!/usr/bin/env python3
"""CLI interface for the SOC Triage Agent."""
import json
import sys
import argparse
from pathlib import Path
from .triage_engine import triage_alert
from .models import Severity


SEVERITY_COLORS = {
    Severity.CRITICAL: "\033[91m",  # red
    Severity.HIGH:     "\033[93m",  # yellow
    Severity.MEDIUM:   "\033[94m",  # blue
    Severity.LOW:      "\033[92m",  # green
}
RESET = "\033[0m"
BOLD  = "\033[1m"


def print_report(report):
    color = SEVERITY_COLORS.get(report.severity, "")
    print(f"\n{'='*60}")
    print(f"{BOLD}  AI SOC TRIAGE REPORT{RESET}")
    print(f"{'='*60}")
    print(f"  Ticket   : {BOLD}{report.alert_id}{RESET}")
    print(f"  Type     : {report.alert_type}")
    print(f"  Severity : {color}{BOLD}{report.severity.value}{RESET}")
    print(f"  Confidence: {report.confidence}%  |  LLM: {report.llm_provider}")
    print(f"\n{BOLD}Summary{RESET}")
    print(f"  {report.summary}")
    print(f"\n{BOLD}Indicators{RESET}")
    for ind in report.indicators:
        rep_color = "\033[91m" if ind.reputation == "malicious" else ("\033[93m" if ind.reputation == "suspicious" else "\033[92m")
        tags = ", ".join(ind.tags) if ind.tags else "none"
        print(f"  [{rep_color}{ind.reputation.upper():10}{RESET}] {ind.indicator_type:6} {ind.indicator}  tags={tags}")
    print(f"\n{BOLD}MITRE ATT&CK Tactics{RESET}")
    for t in report.mitre_tactics:
        print(f"  • {t}")
    print(f"\n{BOLD}Remediation Steps{RESET}")
    for i, step in enumerate(report.remediation_steps, 1):
        print(f"  {i}. {step}")
    print(f"\n  {report.analyst_notes}")
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        prog="soc-triage",
        description="AI-powered SOC alert triage agent",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", "-f", help="Path to JSON alert file")
    group.add_argument("--json", "-j", help="Inline JSON alert string")
    group.add_argument("--sample", "-s", help="Run a built-in sample (ssh/dns/privesc/malware/portscan)")
    parser.add_argument("--output", "-o", choices=["pretty", "json"], default="pretty")
    args = parser.parse_args()

    samples_dir = Path(__file__).parent.parent / "samples"
    sample_map = {
        "ssh":     "ssh_brute_force.json",
        "dns":     "dns_suspicious.json",
        "privesc": "privilege_escalation.json",
        "malware": "malware_hash.json",
        "portscan": "port_scan.json",
    }

    if args.sample:
        fname = sample_map.get(args.sample)
        if not fname:
            print(f"Unknown sample '{args.sample}'. Choose from: {', '.join(sample_map)}")
            sys.exit(1)
        alert_data = json.loads((samples_dir / fname).read_text())
    elif args.file:
        alert_data = json.loads(Path(args.file).read_text())
    else:
        alert_data = json.loads(args.json)

    report = triage_alert(alert_data)

    if args.output == "json":
        print(report.model_dump_json(indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
