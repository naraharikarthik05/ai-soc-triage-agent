# 🛡 AI SOC Triage Agent

[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-26%20passed-brightgreen?style=flat&logo=pytest)](tests/)
[![Status](https://img.shields.io/badge/status-production--ready-blue?style=flat)](.)

> **Automated security alert triage powered by AI** — classify severity, enrich threat indicators, map to MITRE ATT&CK, and generate plain-English remediation steps. Zero-config demo mode, plug in real LLMs when ready.

---

## ✨ Key Features

| Feature | Detail |
|---|---|
| **Multi-Alert Support** | SSH brute-force, DNS tunneling, privilege escalation, malware hash, port scan |
| **Threat Enrichment** | IP/domain/hash reputation (mock DB → VirusTotal/AbuseIPDB plug-in points) |
| **AI Summarization** | Pluggable Claude / GPT-4o / deterministic mock — works with zero API keys |
| **MITRE ATT&CK Mapping** | Auto-maps alert type to relevant tactic IDs (T1110, T1548, T1071…) |
| **Severity Classification** | Critical / High / Medium / Low with confidence score |
| **Dark Web UI** | Paste or click a sample alert, see instant triage in the browser |
| **REST API** | `POST /api/triage` returns structured JSON — easy to integrate with SIEM/SOAR |
| **CLI** | `python -m src.cli --sample ssh` for terminal-native triage |
| **Docker-Ready** | One-command deploy via `docker compose up` |

---

## Architecture

```mermaid
graph LR
    A[Input Sources\nWeb UI · REST API · CLI · JSON] --> B[FastAPI Layer\nPOST /api/triage]
    B --> C[Triage Engine\norchestrator]
    C --> D[Enrichment Module\nIP · Domain · Hash]
    C --> E[Classifier\nSeverity · MITRE · Remediation]
    C --> F[LLM Summarizer\nClaude / GPT-4o / Mock]
    D --> G[Triage Report\nJSON + Web + CLI]
    E --> G
    F --> G
    style A fill:#21262d,stroke:#58a6ff,color:#e6edf3
    style G fill:#21262d,stroke:#3fb950,color:#e6edf3
```

![Architecture Diagram](docs/architecture.svg)

---

## Quickstart — Local (no Docker, no API keys)

```bash
# 1. Clone
git clone https://github.com/naraharikarthik05/ai-soc-triage-agent.git
cd ai-soc-triage-agent

# 2. One-command run (creates venv, installs deps, starts server)
chmod +x run.sh && ./run.sh

# 3. Open browser
open http://localhost:8000
```

That's it. No API keys needed — demo mode is on by default.

---

## Quickstart — Docker

```bash
docker compose up --build
# → http://localhost:8000
```

---

## Enable Real LLM (Optional)

```bash
cp .env.example .env
# Edit .env and uncomment one provider:
#   ANTHROPIC_API_KEY=sk-ant-...
#   OPENAI_API_KEY=sk-...
```

The app auto-detects which key is present and falls back gracefully to mock.

---

## CLI Usage

```bash
# Activate venv first
source .venv/bin/activate

# Built-in samples
python -m src.cli --sample ssh
python -m src.cli --sample privesc
python -m src.cli --sample malware

# From file
python -m src.cli --file samples/dns_suspicious.json

# Inline JSON
python -m src.cli --json '{"alert_type":"port_scan","source_ip":"45.33.32.156"}'

# Output as JSON
python -m src.cli --sample malware --output json
```

---

## REST API

```bash
curl -s -X POST http://localhost:8000/api/triage \
  -H "Content-Type: application/json" \
  -d '{"alert_data": {"alert_type": "ssh_brute_force", "source_ip": "185.220.101.47", "failed_attempts": 487}}'
```

**Interactive docs:** `http://localhost:8000/api/docs`

---

## Sample Output

```
============================================================
  AI SOC TRIAGE REPORT
============================================================
  Ticket   : SSH-20241217-001
  Type     : ssh_brute_force
  Severity : HIGH
  Confidence: 90%  |  LLM: mock

Summary
  A High-severity brute-force attack was detected originating from
  185.220.101.47. The attacker attempted repeated SSH logins with
  487 failed attempts. Threat intelligence flagged 1 malicious
  indicator: 185.220.101.47. Immediate IP block and SSH hardening
  are recommended.

Indicators
  [MALICIOUS  ] ip     185.220.101.47  tags=tor-exit, brute-force

MITRE ATT&CK Tactics
  • T1110 – Brute Force
  • T1021.004 – SSH Remote Services

Remediation Steps
  1. Block source IP at perimeter firewall immediately.
  2. Enforce SSH key-based authentication; disable password auth.
  3. Rate-limit SSH connections (e.g., fail2ban with 5 max retries).
  ...
============================================================
```

---

## Running Tests

```bash
source .venv/bin/activate
pytest tests/ -v
# → 26 passed in 0.33s
```

---

## Project Structure

```
ai-soc-triage-agent/
├── src/
│   ├── api.py              # FastAPI app — routes + UI serving
│   ├── triage_engine.py    # Core orchestrator
│   ├── enrichment.py       # Indicator enrichment (IP/domain/hash)
│   ├── classifier.py       # Severity + MITRE + remediation
│   ├── llm_summarizer.py   # Claude / GPT-4o / mock summarizer
│   ├── models.py           # Pydantic data models
│   └── cli.py              # CLI interface
├── templates/
│   └── index.html          # Dark-themed web UI
├── samples/
│   ├── ssh_brute_force.json
│   ├── dns_suspicious.json
│   ├── privilege_escalation.json
│   ├── malware_hash.json
│   └── port_scan.json
├── tests/
│   ├── test_triage.py      # 18 unit tests
│   └── test_api.py         # 8 API tests
├── docs/
│   └── architecture.svg
├── main.py                 # Uvicorn entry point
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── run.sh                  # One-command quickstart
└── .env.example
```

---

## Extending to Production

- **Real enrichment**: replace `enrichment.py` mock DB with live VirusTotal / AbuseIPDB / Shodan API calls
- **SIEM integration**: wrap `POST /api/triage` as a webhook target from Splunk, Elastic SIEM, or QRadar
- **SOAR playbook**: chain the remediation steps into a SOAR platform (Palo Alto XSOAR, Swimlane) via the JSON API
- **Custom alert types**: add entries to `classifier.py`'s `_MITRE_MAP` and `_REMEDIATION_MAP`

---

## Author

**Narahari Karthik** · [github.com/naraharikarthik05](https://github.com/naraharikarthik05)

*AI Engineering · Cybersecurity / SOC Analysis*

---

## License

[MIT](LICENSE)
