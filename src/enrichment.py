"""Mock threat-intel enrichment. Plug in VirusTotal/AbuseIPDB/Shodan here."""
import re
from typing import Optional
from .models import IndicatorEnrichment

# Deterministic mock data keyed by indicator value
_MOCK_IP_DB = {
    "192.168.1.105": {"reputation": "clean", "country": "Internal", "asn": "RFC1918", "tags": []},
    "185.220.101.47": {"reputation": "malicious", "country": "DE", "asn": "AS205100", "tags": ["tor-exit", "brute-force"]},
    "45.33.32.156":   {"reputation": "suspicious", "country": "US", "asn": "AS63949", "tags": ["scanner"]},
    "10.0.0.1":       {"reputation": "clean", "country": "Internal", "asn": "RFC1918", "tags": []},
    "198.51.100.42":  {"reputation": "malicious", "country": "RU", "asn": "AS12345", "tags": ["c2", "malware"]},
    "203.0.113.99":   {"reputation": "suspicious", "country": "CN", "asn": "AS9808", "tags": ["proxy"]},
}

_MOCK_DOMAIN_DB = {
    "malware-c2.xyz":     {"reputation": "malicious", "tags": ["c2", "malware-distribution"]},
    "update-service.net": {"reputation": "suspicious", "tags": ["phishing"]},
    "github.com":         {"reputation": "clean",     "tags": ["legitimate"]},
    "pastebin.com":       {"reputation": "suspicious", "tags": ["data-exfil"]},
    "evildns.ru":         {"reputation": "malicious", "tags": ["dns-tunnel", "c2"]},
}

_MOCK_HASH_DB = {
    "d41d8cd98f00b204e9800998ecf8427e": {"reputation": "clean",    "tags": ["empty-file"]},
    "44d88612fea8a8f36de82e1278abb02f": {"reputation": "malicious","tags": ["ransomware", "wannacry"]},
    "e3b0c44298fc1c149afbf4c8996fb924": {"reputation": "clean",    "tags": ["known-good"]},
    "5d41402abc4b2a76b9719d911017c592": {"reputation": "suspicious","tags": ["packer"]},
}


def _is_ip(value: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value))


def _is_hash(value: str) -> bool:
    return bool(re.match(r"^[a-fA-F0-9]{32,64}$", value))


def enrich_indicator(indicator: str) -> IndicatorEnrichment:
    if _is_hash(indicator):
        data = _MOCK_HASH_DB.get(indicator.lower(), {"reputation": "unknown", "tags": []})
        return IndicatorEnrichment(
            indicator=indicator,
            indicator_type="hash",
            reputation=data["reputation"],
            tags=data.get("tags", []),
        )
    elif _is_ip(indicator):
        data = _MOCK_IP_DB.get(indicator, {"reputation": "unknown", "country": "?", "asn": "?", "tags": []})
        return IndicatorEnrichment(
            indicator=indicator,
            indicator_type="ip",
            reputation=data["reputation"],
            country=data.get("country"),
            asn=data.get("asn"),
            tags=data.get("tags", []),
        )
    else:
        data = _MOCK_DOMAIN_DB.get(indicator.lower(), {"reputation": "unknown", "tags": []})
        return IndicatorEnrichment(
            indicator=indicator,
            indicator_type="domain",
            reputation=data["reputation"],
            tags=data.get("tags", []),
        )


def collect_indicators(alert: dict) -> list[IndicatorEnrichment]:
    seen = set()
    results = []
    for field in ("source_ip", "destination_ip", "domain", "file_hash"):
        val = alert.get(field)
        if val and val not in seen:
            seen.add(val)
            results.append(enrich_indicator(val))
    return results
