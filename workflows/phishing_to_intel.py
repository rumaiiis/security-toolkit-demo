#!/usr/bin/env python3
"""
Phishing-to-Intel Pipeline Demo

Demonstrates how phish-analyzer and threat-intel-aggregator work together:
1. phish-analyzer extracts IOCs from a suspicious email
2. threat-intel-aggregator checks those IOCs against threat feeds
3. Combined results exported as STIX 2.1

This script uses synthetic data to demonstrate the pipeline.
Run the actual tools for real analysis.
"""
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


BANNER = """
================================================================================
  PHISHING-TO-INTEL PIPELINE
  phish-analyzer  -->  threat-intel-aggregator  -->  STIX 2.1 Bundle
================================================================================
"""


def simulate_phish_analyzer() -> dict:
    """Simulate phish-analyzer extracting IOCs from a suspicious email."""
    print("\n[1/3] Running phish-analyzer on suspicious email...")
    print("      Input: sample_phishing_email.eml")
    print("      From: IT Support <admin@c0ntoso.test> (lookalike domain)")
    print("      Subject: Urgent: Password Reset Required")
    print()

    analysis = {
        "subject": "Urgent: Password Reset Required",
        "from": "admin@c0ntoso.test",
        "risk_score": 85,
        "severity": "high",
        "header_findings": [
            "SPF: fail (sender not authorized for c0ntoso.test)",
            "DKIM: none",
            "DMARC: fail",
            "Display name spoofing detected: 'IT Support' masking admin@c0ntoso.test",
            "Lookalike domain: c0ntoso.test resembles contoso.com",
        ],
        "urls": [
            {
                "original": "https://198.51.100.44/reset-password.php",
                "defanged": "hxxps://198[.]51[.]100[.]44/reset-password[.]php",
                "domain": "198.51.100.44",
            },
            {
                "original": "https://login-verify.evil.test/auth",
                "defanged": "hxxps://login-verify[.]evil[.]test/auth",
                "domain": "login-verify.evil.test",
            },
        ],
        "attachments": [
            {
                "filename": "password_reset_form.html",
                "sha256": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                "type_mismatch": False,
                "is_risky": True,
                "risk_reason": "HTML smuggling indicators detected",
            }
        ],
        "iocs": [
            {"type": "ipv4", "value": "198.51.100.44"},
            {"type": "domain", "value": "c0ntoso.test"},
            {"type": "domain", "value": "login-verify.evil.test"},
            {"type": "url", "value": "https://198.51.100.44/reset-password.php"},
            {"type": "url", "value": "https://login-verify.evil.test/auth"},
            {
                "type": "sha256",
                "value": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            },
        ],
        "mitre_techniques": ["T1566.001", "T1566.002"],
    }

    print("      Risk Score: 85/100 (HIGH)")
    print("      Findings:")
    for f in analysis["header_findings"]:
        print(f"        - {f}")
    print(f"      IOCs extracted: {len(analysis['iocs'])}")
    print(f"      ATT&CK: {', '.join(analysis['mitre_techniques'])}")

    return analysis


def simulate_threat_intel_lookup(iocs: list[dict]) -> list[dict]:
    """Simulate threat-intel-aggregator checking IOCs against feeds."""
    print("\n[2/3] Running threat-intel-aggregator against extracted IOCs...")
    print(f"      Checking {len(iocs)} indicators against URLhaus, ThreatFox, Feodo Tracker")
    print()

    feed_results = {
        "198.51.100.44": {
            "found_in": ["Feodo Tracker", "AbuseIPDB"],
            "threat_type": "c2",
            "malware_family": "Qakbot",
            "confidence": 90,
            "first_seen": "2026-10-15T00:00:00Z",
        },
        "https://198.51.100.44/reset-password.php": {
            "found_in": ["URLhaus"],
            "threat_type": "phishing",
            "malware_family": None,
            "confidence": 85,
            "first_seen": "2026-11-28T00:00:00Z",
        },
        "login-verify.evil.test": {
            "found_in": ["ThreatFox"],
            "threat_type": "phishing",
            "malware_family": "credential_stealer",
            "confidence": 75,
            "first_seen": "2026-11-25T00:00:00Z",
        },
    }

    enriched = []
    for ioc in iocs:
        result = feed_results.get(ioc["value"])
        entry = {**ioc, "enrichment": None}
        if result:
            entry["enrichment"] = result
            feeds = ", ".join(result["found_in"])
            print(f"      MATCH  {ioc['type']:8s} {ioc['value'][:50]}")
            print(f"             Found in: {feeds} | Threat: {result['threat_type']} | Confidence: {result['confidence']}%")
        else:
            print(f"      CLEAN  {ioc['type']:8s} {ioc['value'][:50]}")
        enriched.append(entry)

    matched = sum(1 for e in enriched if e["enrichment"])
    print(f"\n      Results: {matched}/{len(iocs)} indicators found in threat feeds")

    return enriched


def build_stix_bundle(analysis: dict, enriched_iocs: list[dict]) -> dict:
    """Build a STIX 2.1 bundle combining phish-analyzer and threat-intel results."""
    print("\n[3/3] Building combined STIX 2.1 bundle...")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": f"identity--{uuid.uuid4()}",
        "created": now,
        "modified": now,
        "name": "Security Toolkit Pipeline",
        "identity_class": "system",
    }

    objects = [identity]

    for ioc in enriched_iocs:
        pattern_map = {
            "ipv4": f"[ipv4-addr:value = '{ioc['value']}']",
            "domain": f"[domain-name:value = '{ioc['value']}']",
            "url": f"[url:value = '{ioc['value']}']",
            "sha256": f"[file:hashes.'SHA-256' = '{ioc['value']}']",
        }
        pattern = pattern_map.get(ioc["type"])
        if not pattern:
            continue

        description_parts = [f"Extracted from phishing email: {analysis['subject']}"]
        labels = ["phishing"]

        if ioc["enrichment"]:
            feeds = ", ".join(ioc["enrichment"]["found_in"])
            description_parts.append(f"Found in threat feeds: {feeds}")
            if ioc["enrichment"]["threat_type"]:
                labels.append(ioc["enrichment"]["threat_type"])
            if ioc["enrichment"]["malware_family"]:
                description_parts.append(f"Malware family: {ioc['enrichment']['malware_family']}")

        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"{ioc['type']}: {ioc['value'][:60]}",
            "description": ". ".join(description_parts),
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "labels": labels,
            "confidence": ioc["enrichment"]["confidence"] if ioc["enrichment"] else 50,
            "created_by_ref": identity["id"],
        }
        objects.append(indicator)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    print(f"      Bundle created: {len(objects) - 1} indicators + 1 identity")
    return bundle


def main() -> None:
    print(BANNER)

    analysis = simulate_phish_analyzer()
    enriched = simulate_threat_intel_lookup(analysis["iocs"])
    bundle = build_stix_bundle(analysis, enriched)

    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)

    stix_path = output_dir / "phishing_iocs_enriched.stix.json"
    with open(stix_path, "w") as f:
        json.dump(bundle, f, indent=2)

    summary_path = output_dir / "phishing_analysis_summary.json"
    summary = {
        "pipeline": "phishing-to-intel",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "email_subject": analysis["subject"],
        "risk_score": analysis["risk_score"],
        "total_iocs": len(analysis["iocs"]),
        "iocs_in_threat_feeds": sum(1 for e in enriched if e["enrichment"]),
        "mitre_techniques": analysis["mitre_techniques"],
        "stix_bundle": str(stix_path),
    }
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\n{'=' * 80}")
    print("  PIPELINE COMPLETE")
    print(f"{'=' * 80}")
    print(f"  STIX 2.1 bundle:  {stix_path}")
    print(f"  Summary:          {summary_path}")
    print(f"  Risk Score:       {analysis['risk_score']}/100 (HIGH)")
    print(f"  IOCs extracted:   {len(analysis['iocs'])}")
    matched = sum(1 for e in enriched if e["enrichment"])
    print(f"  IOCs in feeds:    {matched}/{len(analysis['iocs'])}")
    print(f"  ATT&CK:           {', '.join(analysis['mitre_techniques'])}")
    print(f"{'=' * 80}\n")


if __name__ == "__main__":
    main()
