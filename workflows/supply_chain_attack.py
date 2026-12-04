#!/usr/bin/env python3
"""
Supply Chain Attack Investigation Pipeline Demo

Demonstrates a software supply chain compromise workflow:
1. container-security-scanner -> scan affected images for injected layers
2. yara-forge -> generate rules for the malicious payload signature
3. threat-intel-aggregator -> correlate C2 infrastructure with known campaigns
4. detection-as-code -> create Sigma rules for the observed TTP pattern
5. attack-path-mapper -> map the blast radius from compromised package

Uses synthetic data throughout. All IPs are RFC 5737 documentation ranges.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path


BANNER = """
================================================================================
  SUPPLY CHAIN ATTACK INVESTIGATION PIPELINE
================================================================================
  container-security-scanner --> yara-forge --> threat-intel-aggregator -->
  detection-as-code --> attack-path-mapper
================================================================================
"""


def _timed(label: str):
    class _timer:
        def __init__(self):
            self.start = 0.0
            self.elapsed = 0.0
        def __enter__(self):
            self.start = time.monotonic()
            return self
        def __exit__(self, *exc):
            self.elapsed = time.monotonic() - self.start
            print(f"      [{self.elapsed:.2f}s]")
    return _timer()


def step_scan_containers() -> dict:
    """Scan container images for injected malicious layers."""
    print("\n[1/5] container-security-scanner: scanning affected images...")

    return {
        "images_scanned": 14,
        "compromised": [
            {
                "image": "registry.corp.test/app/api-gateway:3.2.1",
                "layer": "sha256:4f8e2a...c91d",
                "injected_file": "/usr/local/lib/python3.11/site-packages/requests/adapters_patch.py",
                "file_hash": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
                "behavior": "Exfiltrates environment variables to C2 on import",
                "package": "requests-toolkit==2.31.1",
                "legitimate_package": "requests==2.31.0",
            },
        ],
        "affected_deployments": [
            "api-gateway-prod",
            "api-gateway-staging",
            "batch-processor-prod",
        ],
        "clean_images": 11,
    }


def step_generate_yara(scan: dict) -> dict:
    """Generate YARA rules for the malicious payload."""
    print("\n[2/5] yara-forge: generating detection rules...")

    payload = scan["compromised"][0]
    return {
        "rules_generated": 2,
        "rules": [
            {
                "name": "SUSP_SupplyChain_RequestsPatch",
                "description": "Detects requests library adapter patching used in supply chain attack",
                "strings": [
                    "$env_exfil = \"os.environ\" ascii",
                    "$c2_beacon = \"POST\" ascii",
                    "$pkg_name = \"adapters_patch\" ascii",
                ],
                "condition": "all of them",
                "severity": "critical",
            },
            {
                "name": "SUSP_SupplyChain_EnvExfil",
                "description": "Detects environment variable collection for exfiltration",
                "strings": [
                    "$collect = \"base64.b64encode(json.dumps\" ascii",
                    "$target = /https?:\\/\\/[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+/",
                ],
                "condition": "all of them",
                "severity": "high",
            },
        ],
        "file_hash": payload["file_hash"],
    }


def step_correlate_intel(scan: dict) -> dict:
    """Correlate C2 infrastructure with known campaigns."""
    print("\n[3/5] threat-intel-aggregator: correlating C2 indicators...")

    return {
        "c2_servers": [
            {
                "ip": "198.51.100.199",
                "port": 443,
                "first_seen": "2025-01-10T00:00:00Z",
                "feeds_matched": ["ThreatFox", "URLhaus"],
                "campaign": "Operation PackageSwap",
                "confidence": 0.87,
            },
            {
                "ip": "203.0.113.42",
                "port": 8443,
                "first_seen": "2025-01-12T00:00:00Z",
                "feeds_matched": ["ThreatFox"],
                "campaign": "Operation PackageSwap",
                "confidence": 0.72,
            },
        ],
        "malware_family": "PyPkgStealer",
        "known_campaigns": ["Operation PackageSwap"],
        "ttps": ["T1195.002", "T1059.006", "T1027", "T1041"],
    }


def step_create_detections(intel: dict) -> dict:
    """Create Sigma rules for the observed attack pattern."""
    print("\n[4/5] detection-as-code: generating Sigma detection rules...")

    return {
        "rules_created": 3,
        "rules": [
            {
                "title": "Supply Chain - Malicious Python Package Import",
                "logsource": "process_creation",
                "technique": "T1195.002",
                "detection": "python.exe importing from adapters_patch module",
            },
            {
                "title": "Supply Chain - Environment Variable Exfiltration",
                "logsource": "network_connection",
                "technique": "T1041",
                "detection": "POST to known C2 IPs with base64-encoded payload",
            },
            {
                "title": "Supply Chain - Typosquatted Package Installation",
                "logsource": "process_creation",
                "technique": "T1195.002",
                "detection": "pip install of known typosquatted package names",
            },
        ],
        "converted_to": ["KQL (Sentinel)", "SPL (Splunk)", "Lucene (ELK)"],
    }


def step_map_blast_radius(scan: dict) -> dict:
    """Map the blast radius from the compromised package."""
    print("\n[5/5] attack-path-mapper: mapping blast radius...")

    return {
        "entry_point": "requests-toolkit==2.31.1 (typosquatted package)",
        "affected_services": len(scan["affected_deployments"]),
        "blast_radius": {
            "direct": scan["affected_deployments"],
            "downstream": [
                "payment-processor (calls api-gateway)",
                "user-auth-service (calls api-gateway)",
                "reporting-dashboard (calls batch-processor)",
            ],
            "data_at_risk": [
                "API keys in environment variables",
                "Database connection strings",
                "Cloud provider credentials",
            ],
        },
        "risk_score": 94,
        "containment_actions": [
            "Pin requests to 2.31.0 in all requirements files",
            "Rotate all secrets exposed via environment variables",
            "Rebuild and redeploy affected images from clean base",
            "Block C2 IPs at network perimeter",
            "Scan artifact registry for other typosquatted packages",
        ],
    }


def run_pipeline(output_dir: str = "output") -> dict:
    """Execute the full supply chain investigation pipeline."""
    print(BANNER)
    print(f"  Started: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")

    results = {}

    with _timed("container-security-scanner") as t:
        results["scan"] = step_scan_containers()
    print(f"      Compromised images: {len(results['scan']['compromised'])}/{results['scan']['images_scanned']}")

    with _timed("yara-forge") as t:
        results["yara"] = step_generate_yara(results["scan"])
    print(f"      Rules generated: {results['yara']['rules_generated']}")

    with _timed("threat-intel-aggregator") as t:
        results["intel"] = step_correlate_intel(results["scan"])
    print(f"      Campaign: {results['intel']['known_campaigns'][0]}")

    with _timed("detection-as-code") as t:
        results["detections"] = step_create_detections(results["intel"])
    print(f"      Sigma rules: {results['detections']['rules_created']}")

    with _timed("attack-path-mapper") as t:
        results["blast_radius"] = step_map_blast_radius(results["scan"])
    print(f"      Risk score: {results['blast_radius']['risk_score']}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    out_file = out / "supply_chain_investigation.json"
    out_file.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")

    print(f"\n  Results: {out_file}")
    print("=" * 80)

    return results


if __name__ == "__main__":
    run_pipeline()
