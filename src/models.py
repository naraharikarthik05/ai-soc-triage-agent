from pydantic import BaseModel, Field
from typing import Optional, List
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class AlertType(str, Enum):
    SSH_BRUTE_FORCE = "ssh_brute_force"
    DNS_SUSPICIOUS = "dns_suspicious"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    MALWARE_HASH = "malware_hash"
    PORT_SCAN = "port_scan"
    GENERIC = "generic"


class RawAlert(BaseModel):
    alert_id: Optional[str] = None
    alert_type: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    domain: Optional[str] = None
    file_hash: Optional[str] = None
    username: Optional[str] = None
    timestamp: Optional[str] = None
    failed_attempts: Optional[int] = None
    command: Optional[str] = None
    process: Optional[str] = None
    raw_data: Optional[dict] = None


class IndicatorEnrichment(BaseModel):
    indicator: str
    indicator_type: str  # ip, domain, hash
    reputation: str      # malicious, suspicious, clean, unknown
    country: Optional[str] = None
    asn: Optional[str] = None
    tags: List[str] = []
    source: str = "mock"


class TriageReport(BaseModel):
    alert_id: str
    alert_type: str
    severity: Severity
    summary: str
    indicators: List[IndicatorEnrichment] = []
    mitre_tactics: List[str] = []
    remediation_steps: List[str] = []
    analyst_notes: str = ""
    confidence: int = Field(ge=0, le=100, default=75)
    llm_provider: str = "mock"
