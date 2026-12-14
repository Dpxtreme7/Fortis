"""Automated IOC Extractor & MITRE ATT&CK TTP Enrichment Module for Fortis."""
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List

IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "url": re.compile(r"https?://[^\s\"'<>]+"),
    "risky_ports": re.compile(r"\b(?:0\.0\.0\.0:)?(22|23|3306|3389|5432|6379|27017)\b"),
}

ATTACK_RULES = [
    {
        "technique_id": "T1611",
        "name": "Escape to Host",
        "tactic": "Privilege Escalation",
        "patterns": [r"privileged\s*:\s*true", r"/var/run/docker\.sock", r"pid\s*:\s*host"],
    },
    {
        "technique_id": "T1552.001",
        "name": "Unsecured Credentials: Credentials In Files",
        "tactic": "Credential Access",
        "patterns": [r"(?:password|secret|api_key|token)\s*[:=]\s*[\"'a-zA-Z0-9_\-!@#$%^&*]{4,}"],
    },
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "patterns": [r"0\.0\.0\.0:(?:5432|3306|6379|27017)", r"autoindex\s+on", r"SELECT\s+.*\+\s*"],
    },
    {
        "technique_id": "T1557",
        "name": "Adversary-in-the-Middle (Weak TLS)",
        "tactic": "Credential Access",
        "patterns": [r"TLSv1(?:\.0|\.1)?\b", r"RC4", r"SSLv3"],
    },
    {
        "technique_id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts (Over-permissive IAM)",
        "tactic": "Privilege Escalation",
        "patterns": [r'"Action"\s*:\s*"\*"', r'"Resource"\s*:\s*"\*"', r"AdministratorAccess"],
    },
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact (Ransomware / IR Readiness Gap)",
        "tactic": "Impact",
        "patterns": [r"ransomware", r"no\s+immutable\s+backup", r"backup.*untested"],
    },
]


@dataclass
class EnrichmentReport:
    source_file: str
    iocs: Dict[str, List[str]] = field(default_factory=dict)
    mitre_techniques: List[Dict[str, str]] = field(default_factory=list)
    risk_level: str = "LOW"

    def to_dict(self) -> Dict:
        return asdict(self)


def extract_iocs(text: str) -> Dict[str, List[str]]:
    results: Dict[str, List[str]] = {}
    for key, pattern in IOC_PATTERNS.items():
        matches = sorted(set(pattern.findall(text)))
        if matches:
            results[key] = matches
    return results


def map_mitre_attack(text: str) -> List[Dict[str, str]]:
    matched = []
    for rule in ATTACK_RULES:
        if any(re.search(p, text, re.IGNORECASE) for p in rule["patterns"]):
            matched.append({
                "technique_id": rule["technique_id"],
                "name": rule["name"],
                "tactic": rule["tactic"],
            })
    return matched


def enrich_artifact(file_path: Path) -> EnrichmentReport:
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    iocs = extract_iocs(content)
    techniques = map_mitre_attack(content)
    score = len(techniques) * 2 + sum(len(v) for v in iocs.values())
    if score >= 6:
        risk = "CRITICAL"
    elif score >= 4:
        risk = "HIGH"
    elif score >= 2:
        risk = "MEDIUM"
    else:
        risk = "LOW"
    return EnrichmentReport(
        source_file=file_path.name,
        iocs=iocs,
        mitre_techniques=techniques,
        risk_level=risk,
    )


def enrich_directory(folder: Path) -> List[EnrichmentReport]:
    return [enrich_artifact(p) for p in sorted(folder.iterdir()) if p.is_file()]
