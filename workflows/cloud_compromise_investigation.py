#!/usr/bin/env python3
"""
Cloud Compromise Investigation Pipeline Demo

Demonstrates a cloud-focused incident investigation workflow:
1. cloud-audit-toolkit -> scan cloud config for initial compromise vector
2. entra-posture-audit -> check identity posture for privilege escalation
3. threat-intel-aggregator -> enrich attacker IPs/domains
4. detection-as-code -> generate detection rules for observed TTPs
5. sentinel-coverage-dashboard -> verify detection coverage gaps

Uses synthetic data throughout. All IPs are RFC 5737 documentation ranges.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path


BANNER = """
================================================================================
  CLOUD COMPROMISE INVESTIGATION PIPELINE
================================================================================
  cloud-audit-toolkit --> entra-posture-audit --> threat-intel-aggregator -->
  detection-as-code --> sentinel-coverage-dashboard
================================================================================
"""


def _timed(label: str):
    """Decorator to time pipeline stages."""
    def decorator(func):
        def wrapper(*args, **kwargs):
            start = time.monotonic()
            result = func(*args, **kwargs)
            elapsed = (time.monotonic() - start) * 1000
            result["_benchmark_ms"] = round(elapsed, 1)
            print(f"  [BENCH] {label}: {elapsed:.1f}ms")
            return result
        return wrapper
    return decorator


@_timed("Cloud Audit")
def step_cloud_audit() -> dict:
    """Step 1: Scan cloud configuration for compromise indicators."""
    print("\n" + "=" * 60)
    print("  STEP 1/5: CLOUD-AUDIT-TOOLKIT -- Compromise Vector Scan")
    print("=" * 60)

    findings = [
        {
            "resource": "storage-account-prod",
            "provider": "azure",
            "finding": "Public blob container with sensitive data exposed",
            "severity": "critical",
            "mitre": "T1530",
            "detail": "Container 'backup-exports' publicly accessible since 2026-11-28",
        },
        {
            "resource": "iam-role/LambdaAdmin",
            "provider": "aws",
            "finding": "Overprivileged Lambda role with admin access",
            "severity": "high",
            "mitre": "T1078.004",
            "detail": "Role allows iam:*, s3:*, ec2:* across all resources",
        },
        {
            "resource": "svc-data-pipeline",
            "provider": "azure",
            "finding": "Service principal with key not rotated in 180+ days",
            "severity": "high",
            "mitre": "T1098.001",
            "detail": "Client secret expired but application still authenticating",
        },
        {
            "resource": "gcs-bucket-analytics",
            "provider": "gcp",
            "finding": "Bucket-level logging disabled on data lake",
            "severity": "medium",
            "mitre": "T1562.008",
            "detail": "No audit trail for object access since 2026-10-15",
        },
    ]

    for f in findings:
        print(f"  [{f['severity'].upper():8s}] [{f['provider'].upper():5s}] {f['resource']}")
        print(f"             {f['finding']}")
        print(f"             {f['mitre']} | {f['detail']}")

    print(f"\n  Initial vector: Public blob container (T1530)")
    print(f"  Pivot risk: Overprivileged Lambda role (T1078.004)")

    return {"findings": findings, "initial_vector": "T1530"}


@_timed("Entra Posture")
def step_entra_audit() -> dict:
    """Step 2: Check identity posture for privilege escalation paths."""
    print("\n" + "=" * 60)
    print("  STEP 2/5: ENTRA-POSTURE-AUDIT -- Identity Risk Assessment")
    print("=" * 60)

    risks = [
        {
            "principal": "svc-data-pipeline@corp.test",
            "type": "service_principal",
            "risk": "Application has Directory.ReadWrite.All without admin consent review",
            "severity": "critical",
            "mitre": "T1098",
        },
        {
            "principal": "admin-team@corp.test",
            "type": "group",
            "risk": "Global Admin group has 12 members (recommended: max 5)",
            "severity": "high",
            "mitre": "T1078.004",
        },
        {
            "principal": "legacy-sync@corp.test",
            "type": "service_principal",
            "risk": "Application uses legacy authentication (no MFA enforced)",
            "severity": "high",
            "mitre": "T1078",
        },
        {
            "principal": "break-glass@corp.test",
            "type": "user",
            "risk": "Emergency access account last reviewed 90+ days ago",
            "severity": "medium",
            "mitre": "T1078.004",
        },
    ]

    for r in risks:
        print(f"  [{r['severity'].upper():8s}] {r['principal']}")
        print(f"             {r['risk']}")

    compromised_spn = "svc-data-pipeline@corp.test"
    print(f"\n  Likely compromised: {compromised_spn}")
    print(f"  Escalation path: SP -> Directory.ReadWrite.All -> Global Admin")

    return {"risks": risks, "compromised_principal": compromised_spn}


@_timed("Threat Intel Enrichment")
def step_threat_intel(initial_vector: str) -> dict:
    """Step 3: Enrich attacker infrastructure against threat feeds."""
    print("\n" + "=" * 60)
    print("  STEP 3/5: THREAT-INTEL-AGGREGATOR -- Attacker Infrastructure")
    print("=" * 60)

    iocs = [
        {
            "indicator": "198.51.100.44",
            "type": "ipv4",
            "feeds_matched": 3,
            "confidence": 87,
            "tags": ["cloud-targeting", "credential-theft"],
            "first_seen": "2026-11-15",
        },
        {
            "indicator": "api-auth.malware-c2.test",
            "type": "domain",
            "feeds_matched": 2,
            "confidence": 72,
            "tags": ["phishing-infra", "token-theft"],
            "first_seen": "2026-11-20",
        },
        {
            "indicator": "203.0.113.88",
            "type": "ipv4",
            "feeds_matched": 1,
            "confidence": 45,
            "tags": ["scanning", "cloud-enum"],
            "first_seen": "2026-12-01",
        },
    ]

    for ioc in iocs:
        print(f"  [{ioc['confidence']:3d}%] {ioc['indicator']} ({ioc['type']})")
        print(f"         Feeds: {ioc['feeds_matched']} | Tags: {', '.join(ioc['tags'])}")

    print(f"\n  High-confidence IOCs: {sum(1 for i in iocs if i['confidence'] >= 70)}")
    print(f"  Attribution: Cloud-targeting threat actor, active since 2026-11-15")

    return {"iocs": iocs}


@_timed("Detection Generation")
def step_detection_rules(iocs: list[dict], risks: list[dict]) -> dict:
    """Step 4: Generate detection rules for observed TTPs."""
    print("\n" + "=" * 60)
    print("  STEP 4/5: DETECTION-AS-CODE -- Rule Generation")
    print("=" * 60)

    rules = [
        {
            "name": "Suspicious Service Principal Activity",
            "type": "sigma",
            "mitre": "T1098",
            "severity": "high",
            "data_source": "AzureActivity",
        },
        {
            "name": "Public Storage Access from Known Threat IP",
            "type": "kql",
            "mitre": "T1530",
            "severity": "critical",
            "data_source": "StorageBlobLogs",
        },
        {
            "name": "Excessive Directory Permission Enumeration",
            "type": "sigma",
            "mitre": "T1069.003",
            "severity": "medium",
            "data_source": "AuditLogs",
        },
        {
            "name": "Legacy Auth from External IP Range",
            "type": "kql",
            "mitre": "T1078",
            "severity": "high",
            "data_source": "SigninLogs",
        },
    ]

    for r in rules:
        print(f"  Generated: {r['name']}")
        print(f"             Type: {r['type']} | {r['mitre']} | Source: {r['data_source']}")

    print(f"\n  Rules generated: {len(rules)}")
    print(f"  Types: {len([r for r in rules if r['type'] == 'sigma'])} Sigma, "
          f"{len([r for r in rules if r['type'] == 'kql'])} KQL")

    return {"rules": rules}


@_timed("Coverage Check")
def step_coverage_check(rules: list[dict]) -> dict:
    """Step 5: Verify detection coverage gaps."""
    print("\n" + "=" * 60)
    print("  STEP 5/5: SENTINEL-COVERAGE-DASHBOARD -- Gap Analysis")
    print("=" * 60)

    techniques_observed = ["T1530", "T1098", "T1098.001", "T1078", "T1078.004",
                           "T1562.008", "T1069.003"]
    techniques_covered = ["T1530", "T1098", "T1078", "T1069.003"]
    techniques_gaps = [t for t in techniques_observed if t not in techniques_covered]

    coverage_pct = len(techniques_covered) / len(techniques_observed) * 100

    print(f"  Techniques observed: {len(techniques_observed)}")
    print(f"  Techniques covered:  {len(techniques_covered)}")
    print(f"  Coverage: {coverage_pct:.0f}%")
    print(f"\n  GAPS:")
    for t in techniques_gaps:
        print(f"    {t} -- no active detection rule")

    return {
        "observed": techniques_observed,
        "covered": techniques_covered,
        "gaps": techniques_gaps,
        "coverage_pct": round(coverage_pct, 1),
    }


def main() -> None:
    print(BANNER)

    cloud = step_cloud_audit()
    entra = step_entra_audit()
    intel = step_threat_intel(cloud["initial_vector"])
    rules = step_detection_rules(intel["iocs"], entra["risks"])
    coverage = step_coverage_check(rules["rules"])

    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)

    benchmarks = {
        "cloud_audit_ms": cloud["_benchmark_ms"],
        "entra_posture_ms": entra["_benchmark_ms"],
        "threat_intel_ms": intel["_benchmark_ms"],
        "detection_gen_ms": rules["_benchmark_ms"],
        "coverage_check_ms": coverage["_benchmark_ms"],
    }
    total_ms = sum(benchmarks.values())

    report = {
        "pipeline": "cloud-compromise-investigation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "initial_vector": cloud["initial_vector"],
        "compromised_principal": entra["compromised_principal"],
        "iocs_found": len(intel["iocs"]),
        "rules_generated": len(rules["rules"]),
        "coverage_pct": coverage["coverage_pct"],
        "coverage_gaps": coverage["gaps"],
        "benchmarks": benchmarks,
        "total_pipeline_ms": round(total_ms, 1),
    }

    report_path = output_dir / "cloud_compromise_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n{'=' * 80}")
    print("  CLOUD COMPROMISE INVESTIGATION COMPLETE")
    print(f"{'=' * 80}")
    print(f"  Initial vector:  Public blob (T1530)")
    print(f"  Compromised:     {entra['compromised_principal']}")
    print(f"  IOCs found:      {len(intel['iocs'])}")
    print(f"  Rules generated: {len(rules['rules'])}")
    print(f"  Coverage:        {coverage['coverage_pct']}% ({len(coverage['gaps'])} gaps)")
    print(f"\n  Pipeline benchmarks:")
    for stage, ms in benchmarks.items():
        print(f"    {stage}: {ms:.1f}ms")
    print(f"    TOTAL: {total_ms:.1f}ms")
    print(f"\n  Report: {report_path}")
    print(f"{'=' * 80}\n")


if __name__ == "__main__":
    main()
