from pathlib import Path
from core.threat_intel import extract_iocs, map_mitre_attack, enrich_artifact


def test_extract_iocs_detects_ips_cves_and_ports():
    sample = "Host 10.0.0.5 exposed 0.0.0.0:5432 affected by CVE-2024-12345"
    iocs = extract_iocs(sample)
    assert "10.0.0.5" in iocs["ipv4"]
    assert "CVE-2024-12345" in iocs["cve"]
    assert "5432" in iocs["risky_ports"]


def test_map_mitre_attack_detects_container_escape_and_weak_tls():
    sample = "privileged: true\nssl_protocols TLSv1 TLSv1.1;"
    ttps = map_mitre_attack(sample)
    ids = {t["technique_id"] for t in ttps}
    assert "T1611" in ids
    assert "T1557" in ids


def test_enrich_artifact_assigns_risk_level(tmp_path: Path):
    f = tmp_path / "bad_docker.yml"
    f.write_text('privileged: true\nports: ["0.0.0.0:5432:5432"]\npassword: SuperSecret123\n', encoding="utf-8")
    report = enrich_artifact(f)
    assert report.risk_level in {"HIGH", "CRITICAL"}
    assert len(report.mitre_techniques) >= 2
