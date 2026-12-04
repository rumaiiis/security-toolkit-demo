#!/usr/bin/env python3
"""
Full Incident Response Pipeline Demo

Demonstrates an end-to-end incident workflow using multiple tools:
1. phish-analyzer  -> extract IOCs from phishing email
2. threat-intel-aggregator -> enrich IOCs against threat feeds
3. evtx-triage -> scan endpoint logs for related activity
4. yara-forge -> generate YARA rules from artifacts
5. ir-playbook-runner -> execute response playbook
6. soc-metrics-tracker -> record incident metrics

This script uses synthetic data to demonstrate the pipeline.
Run the actual tools for real analysis.
"""
import json
from datetime import datetime, timezone
from pathlib import Path


BANNER = """
================================================================================
  FULL INCIDENT RESPONSE PIPELINE
================================================================================
  phish-analyzer --> threat-intel-aggregator --> evtx-triage -->
  yara-forge --> ir-playbook-runner --> soc-metrics-tracker
================================================================================
"""


def step_phish_analysis() -> dict:
    """Step 1: Analyze phishing email."""
    print("\n" + "=" * 60)
    print("  STEP 1/6: PHISH-ANALYZER -- Email Analysis")
    print("=" * 60)
    print("  Input: suspicious_email.eml")
    print("  Risk Score: 92/100 (CRITICAL)")
    print("  Findings:")
    print("    - SPF: fail | DKIM: none | DMARC: fail")
    print("    - Lookalike domain: micros0ft-support.test")
    print("    - Credential harvesting URL detected")
    print("    - Malicious attachment: invoice.html (HTML smuggling)")

    return {
        "risk_score": 92,
        "iocs": [
            {"type": "domain", "value": "micros0ft-support.test"},
            {"type": "ipv4", "value": "203.0.113.42"},
            {"type": "url", "value": "https://203.0.113.42/harvest/login.php"},
            {"type": "sha256", "value": "deadbeef" * 8},
        ],
        "mitre": ["T1566.001", "T1566.002"],
        "affected_user": "CORP\\mwilson",
    }


def step_threat_intel(iocs: list[dict]) -> dict:
    """Step 2: Enrich IOCs."""
    print("\n" + "=" * 60)
    print("  STEP 2/6: THREAT-INTEL-AGGREGATOR -- IOC Enrichment")
    print("=" * 60)
    print(f"  Checking {len(iocs)} indicators...")

    enriched = {
        "203.0.113.42": {
            "feeds": ["Feodo Tracker", "AbuseIPDB"],
            "threat": "c2",
            "malware": "IcedID",
            "confidence": 95,
        },
        "micros0ft-support.test": {
            "feeds": ["ThreatFox", "PhishTank"],
            "threat": "phishing",
            "malware": None,
            "confidence": 88,
        },
    }

    for ioc in iocs:
        info = enriched.get(ioc["value"])
        if info:
            feeds = ", ".join(info["feeds"])
            print(f"  MATCH  {ioc['type']:8s} {ioc['value'][:45]}")
            print(f"         Feeds: {feeds} | Confidence: {info['confidence']}%")
        else:
            print(f"  CLEAN  {ioc['type']:8s} {ioc['value'][:45]}")

    matches = sum(1 for i in iocs if i["value"] in enriched)
    print(f"\n  Results: {matches}/{len(iocs)} in threat feeds")
    print("  Campaign: IcedID distribution (financial sector targeting)")

    return {
        "matches": matches,
        "campaign": "IcedID financial sector",
        "enriched": enriched,
        "risk_elevation": "CRITICAL -- known active campaign",
    }


def step_evtx_triage(affected_user: str, iocs: list[dict]) -> dict:
    """Step 3: Scan endpoint logs."""
    print("\n" + "=" * 60)
    print("  STEP 3/6: EVTX-TRIAGE -- Endpoint Log Analysis")
    print("=" * 60)
    print(f"  Scanning logs for activity by {affected_user}...")
    print(f"  Cross-referencing {len(iocs)} IOCs against event data...")

    findings = [
        {
            "event": "PowerShell download cradle executed",
            "severity": "critical",
            "host": "WS-ACCT-07",
            "timestamp": "2026-11-29T09:14:22Z",
            "mitre": "T1059.001",
        },
        {
            "event": "Outbound connection to 203.0.113.42:443",
            "severity": "critical",
            "host": "WS-ACCT-07",
            "timestamp": "2026-11-29T09:14:35Z",
            "mitre": "T1071.001",
        },
        {
            "event": "LSASS access by suspicious process",
            "severity": "critical",
            "host": "WS-ACCT-07",
            "timestamp": "2026-11-29T09:16:02Z",
            "mitre": "T1003.001",
        },
        {
            "event": "Scheduled task created for persistence",
            "severity": "high",
            "host": "WS-ACCT-07",
            "timestamp": "2026-11-29T09:17:44Z",
            "mitre": "T1053.005",
        },
        {
            "event": "SMB connection to DC01 ADMIN$ share",
            "severity": "high",
            "host": "DC01",
            "timestamp": "2026-11-29T09:22:11Z",
            "mitre": "T1021.002",
        },
    ]

    for f in findings:
        sev = f["severity"].upper()
        print(f"  [{sev:8s}] {f['event']}")
        print(f"             {f['host']} @ {f['timestamp']} | {f['mitre']}")

    compromised = list({f["host"] for f in findings})
    print(f"\n  Compromised hosts: {', '.join(compromised)}")
    print(f"  Events correlated: {len(findings)}")
    print("  Attack phase: Post-exploitation with lateral movement")

    return {
        "findings": findings,
        "compromised_hosts": compromised,
        "attack_phase": "post-exploitation",
    }


def step_yara_generation(iocs: list[dict]) -> dict:
    """Step 4: Generate YARA rules."""
    print("\n" + "=" * 60)
    print("  STEP 4/6: YARA-FORGE -- Detection Rule Generation")
    print("=" * 60)

    rules = [
        {
            "name": "MAL_IcedID_Loader_HTML_Smuggling",
            "description": "Detects HTML smuggling loader associated with IcedID campaign",
            "strings_count": 4,
            "quality_score": 88,
        },
        {
            "name": "MAL_IcedID_C2_Beacon",
            "description": "Detects IcedID C2 beacon network patterns",
            "strings_count": 3,
            "quality_score": 82,
        },
        {
            "name": "SUSP_PowerShell_Download_Cradle",
            "description": "Detects PowerShell download cradle execution patterns",
            "strings_count": 5,
            "quality_score": 75,
        },
    ]

    for r in rules:
        print(f"  Generated: {r['name']}")
        print(f"             {r['description']}")
        print(f"             Strings: {r['strings_count']} | Quality: {r['quality_score']}/100")
        print()

    print(f"  Total rules generated: {len(rules)}")
    print(f"  Average quality: {sum(r['quality_score'] for r in rules) // len(rules)}/100")

    return {"rules": rules, "total": len(rules)}


def step_playbook_execution(compromised_hosts: list[str], iocs: list[dict]) -> dict:
    """Step 5: Execute response playbook."""
    print("\n" + "=" * 60)
    print("  STEP 5/6: IR-PLAYBOOK-RUNNER -- Automated Response")
    print("=" * 60)
    print("  Playbook: phishing-with-lateral-movement.yml")
    print("  Mode: DRY-RUN (no changes applied)")
    print()

    actions = [
        {"step": "isolate_host", "target": "WS-ACCT-07", "status": "would_execute", "action": "Network isolation via EDR API"},
        {"step": "isolate_host", "target": "DC01", "status": "skipped", "action": "DC isolation requires manual approval"},
        {"step": "disable_account", "target": "CORP\\mwilson", "status": "would_execute", "action": "Disable AD account + revoke sessions"},
        {"step": "block_ioc", "target": "203.0.113.42", "status": "would_execute", "action": "Add to firewall blocklist"},
        {"step": "block_ioc", "target": "micros0ft-support.test", "status": "would_execute", "action": "Add to DNS sinkhole"},
        {"step": "collect_artifacts", "target": "WS-ACCT-07", "status": "would_execute", "action": "Memory dump + disk image"},
        {"step": "notify", "target": "soc-channel", "status": "would_execute", "action": "Slack alert with incident summary"},
        {"step": "notify", "target": "incident-manager", "status": "would_execute", "action": "PagerDuty escalation"},
        {"step": "create_ticket", "target": "IR-2026-0847", "status": "would_execute", "action": "JIRA incident ticket"},
    ]

    for a in actions:
        icon = "SKIP" if a["status"] == "skipped" else "EXEC"
        print(f"  [{icon}] {a['step']:20s} -> {a['target']}")
        print(f"         {a['action']}")

    executed = sum(1 for a in actions if a["status"] == "would_execute")
    print(f"\n  Actions planned: {len(actions)} ({executed} would execute, {len(actions) - executed} skipped)")
    print("  Note: DRY-RUN mode -- no actions were actually performed")

    return {"actions": actions, "mode": "dry-run", "planned": executed}


def step_metrics_recording() -> dict:
    """Step 6: Record SOC metrics."""
    print("\n" + "=" * 60)
    print("  STEP 6/6: SOC-METRICS-TRACKER -- Incident Metrics")
    print("=" * 60)

    metrics = {
        "incident_id": "IR-2026-0847",
        "category": "phishing",
        "severity": "critical",
        "ttd_minutes": 14,
        "ttr_minutes": 38,
        "source": "email_gateway_alert",
        "true_positive": True,
        "escalated": True,
        "mitre_techniques": [
            "T1566.001", "T1566.002", "T1059.001", "T1071.001",
            "T1003.001", "T1053.005", "T1021.002",
        ],
        "compromised_assets": 2,
        "data_loss": False,
    }

    print(f"  Incident:           {metrics['incident_id']}")
    print(f"  Category:           {metrics['category']} ({metrics['severity']})")
    print(f"  Time to Detect:     {metrics['ttd_minutes']} minutes")
    print(f"  Time to Respond:    {metrics['ttr_minutes']} minutes")
    print(f"  True Positive:      {metrics['true_positive']}")
    print(f"  Escalated:          {metrics['escalated']}")
    print(f"  ATT&CK Techniques:  {len(metrics['mitre_techniques'])}")
    print(f"  Assets Compromised: {metrics['compromised_assets']}")
    print(f"  Data Loss:          {metrics['data_loss']}")

    return metrics


def main() -> None:
    print(BANNER)

    phish = step_phish_analysis()
    intel = step_threat_intel(phish["iocs"])
    triage = step_evtx_triage(phish["affected_user"], phish["iocs"])
    yara = step_yara_generation(phish["iocs"])
    playbook = step_playbook_execution(triage["compromised_hosts"], phish["iocs"])
    metrics = step_metrics_recording()

    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)

    report = {
        "pipeline": "full-incident-response",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "incident_id": metrics["incident_id"],
        "summary": {
            "trigger": "Phishing email with IcedID loader",
            "campaign": intel["campaign"],
            "risk_score": phish["risk_score"],
            "severity": "critical",
            "iocs_extracted": len(phish["iocs"]),
            "iocs_in_feeds": intel["matches"],
            "endpoint_findings": len(triage["findings"]),
            "compromised_hosts": triage["compromised_hosts"],
            "yara_rules_generated": yara["total"],
            "response_actions_planned": playbook["planned"],
            "ttd_minutes": metrics["ttd_minutes"],
            "ttr_minutes": metrics["ttr_minutes"],
            "mitre_techniques": list({
                t for f in triage["findings"] for t in [f["mitre"]]
            } | set(phish["mitre"])),
        },
        "tools_used": [
            "phish-analyzer",
            "threat-intel-aggregator",
            "evtx-triage",
            "yara-forge",
            "ir-playbook-runner",
            "soc-metrics-tracker",
        ],
    }

    report_path = output_dir / "full_incident_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n{'=' * 80}")
    print("  FULL INCIDENT PIPELINE COMPLETE")
    print(f"{'=' * 80}")
    print(f"  Incident:       {metrics['incident_id']}")
    print(f"  Campaign:       {intel['campaign']}")
    print(f"  Risk Score:     {phish['risk_score']}/100 (CRITICAL)")
    print(f"  IOCs:           {len(phish['iocs'])} extracted, {intel['matches']} in feeds")
    print(f"  Findings:       {len(triage['findings'])} endpoint detections")
    print(f"  Hosts:          {', '.join(triage['compromised_hosts'])}")
    print(f"  YARA Rules:     {yara['total']} generated")
    print(f"  Response:       {playbook['planned']} actions planned (dry-run)")
    print(f"  MTTD:           {metrics['ttd_minutes']} min | MTTR: {metrics['ttr_minutes']} min")
    print(f"  ATT&CK:         {len(report['summary']['mitre_techniques'])} techniques")
    print(f"  Report:         {report_path}")
    print(f"{'=' * 80}")
    print()
    print("  Tools demonstrated: " + " -> ".join(report["tools_used"]))
    print()


if __name__ == "__main__":
    main()
