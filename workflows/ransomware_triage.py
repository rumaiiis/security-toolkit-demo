#!/usr/bin/env python3
"""
Ransomware Triage Pipeline Demo

Demonstrates a rapid ransomware response workflow:
1. evtx-triage -> scan for ransomware indicators in endpoint logs
2. yara-forge -> generate rules from ransomware artifacts
3. network-pcap-analyzer -> identify C2 and exfil traffic
4. ir-playbook-runner -> execute containment playbook
5. soc-metrics-tracker -> record response metrics

Uses synthetic data throughout. All IPs are RFC 5737 documentation ranges.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path


BANNER = """
================================================================================
  RANSOMWARE TRIAGE PIPELINE
================================================================================
  evtx-triage --> yara-forge --> network-pcap-analyzer -->
  ir-playbook-runner --> soc-metrics-tracker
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


@_timed("EVTX Triage")
def step_evtx_scan() -> dict:
    """Step 1: Scan endpoint logs for ransomware indicators."""
    print("\n" + "=" * 60)
    print("  STEP 1/5: EVTX-TRIAGE -- Ransomware Indicator Scan")
    print("=" * 60)
    print("  Scanning 3 hosts for ransomware activity patterns...")

    findings = [
        {
            "host": "FS-01.corp.test",
            "event": "Mass file rename operation (.locked extension)",
            "severity": "critical",
            "timestamp": "2026-12-01T03:14:22Z",
            "mitre": "T1486",
            "count": 847,
        },
        {
            "host": "FS-01.corp.test",
            "event": "Volume shadow copy deletion via vssadmin",
            "severity": "critical",
            "timestamp": "2026-12-01T03:14:08Z",
            "mitre": "T1490",
        },
        {
            "host": "WS-FIN-03.corp.test",
            "event": "PsExec remote execution to file server",
            "severity": "high",
            "timestamp": "2026-12-01T03:12:55Z",
            "mitre": "T1021.002",
        },
        {
            "host": "WS-FIN-03.corp.test",
            "event": "Cobalt Strike beacon DLL loaded",
            "severity": "critical",
            "timestamp": "2026-12-01T03:10:11Z",
            "mitre": "T1055",
        },
        {
            "host": "DC01.corp.test",
            "event": "GPO created for payload distribution",
            "severity": "critical",
            "timestamp": "2026-12-01T03:11:33Z",
            "mitre": "T1484.001",
        },
    ]

    for f in findings:
        print(f"  [{f['severity'].upper():8s}] {f['host']}: {f['event']}")
        print(f"             {f['timestamp']} | {f['mitre']}")

    compromised = sorted({f["host"] for f in findings})
    print(f"\n  Compromised hosts: {', '.join(compromised)}")
    print(f"  Kill chain phase: Execution + Impact (encryption active)")

    return {
        "findings": findings,
        "compromised_hosts": compromised,
        "encryption_active": True,
    }


@_timed("YARA Generation")
def step_yara_rules() -> dict:
    """Step 2: Generate YARA rules from ransomware artifacts."""
    print("\n" + "=" * 60)
    print("  STEP 2/5: YARA-FORGE -- Ransomware Rule Generation")
    print("=" * 60)

    rules = [
        {"name": "RANSOM_LockBit_Encryptor", "quality": 91,
         "description": "LockBit 3.0 encryptor binary patterns"},
        {"name": "RANSOM_CobaltStrike_Beacon", "quality": 87,
         "description": "Cobalt Strike beacon shellcode markers"},
        {"name": "RANSOM_VSS_Deletion", "quality": 78,
         "description": "Shadow copy deletion command patterns"},
    ]

    for r in rules:
        print(f"  Generated: {r['name']} (quality: {r['quality']}/100)")
        print(f"             {r['description']}")

    return {"rules": rules}


@_timed("PCAP Analysis")
def step_pcap_analysis() -> dict:
    """Step 3: Analyze network traffic for C2 and exfil."""
    print("\n" + "=" * 60)
    print("  STEP 3/5: NETWORK-PCAP-ANALYZER -- C2/Exfil Detection")
    print("=" * 60)

    connections = [
        {
            "src": "192.0.2.50 (WS-FIN-03)",
            "dst": "198.51.100.77:443",
            "protocol": "HTTPS",
            "type": "c2_beacon",
            "bytes_out": 2_400,
            "bytes_in": 184_000,
            "interval": "60s periodic",
        },
        {
            "src": "192.0.2.50 (WS-FIN-03)",
            "dst": "203.0.113.200:8443",
            "protocol": "HTTPS",
            "type": "data_exfiltration",
            "bytes_out": 487_000_000,
            "bytes_in": 12_000,
            "interval": "sustained",
        },
        {
            "src": "192.0.2.10 (DC01)",
            "dst": "198.51.100.77:443",
            "protocol": "HTTPS",
            "type": "c2_beacon",
            "bytes_out": 1_800,
            "bytes_in": 92_000,
            "interval": "60s periodic",
        },
    ]

    for c in connections:
        mb_out = c["bytes_out"] / 1_000_000
        print(f"  {c['type'].upper():20s} {c['src']} -> {c['dst']}")
        print(f"                       {c['protocol']} | {mb_out:.1f}MB out | {c['interval']}")

    total_exfil = sum(c["bytes_out"] for c in connections if c["type"] == "data_exfiltration")
    print(f"\n  C2 servers: 198.51.100.77, 203.0.113.200")
    print(f"  Data exfiltrated: {total_exfil / 1_000_000:.0f}MB (before encryption)")

    return {
        "connections": connections,
        "c2_servers": ["198.51.100.77", "203.0.113.200"],
        "exfil_bytes": total_exfil,
    }


@_timed("Playbook Execution")
def step_containment(compromised_hosts: list[str], c2_servers: list[str]) -> dict:
    """Step 4: Execute containment playbook."""
    print("\n" + "=" * 60)
    print("  STEP 4/5: IR-PLAYBOOK-RUNNER -- Containment")
    print("=" * 60)
    print("  Playbook: ransomware-containment.yml (DRY-RUN)")

    actions = []
    for host in compromised_hosts:
        actions.append({"step": "isolate_host", "target": host, "status": "would_execute"})
        print(f"  [EXEC] isolate_host -> {host}")

    for ip in c2_servers:
        actions.append({"step": "block_ip", "target": ip, "status": "would_execute"})
        print(f"  [EXEC] block_ip -> {ip}")

    actions.append({"step": "disable_gpo", "target": "malicious GPO", "status": "would_execute"})
    actions.append({"step": "reset_passwords", "target": "compromised accounts", "status": "would_execute"})
    actions.append({"step": "notify_management", "target": "CISO", "status": "would_execute"})

    print(f"  [EXEC] disable_gpo -> malicious GPO")
    print(f"  [EXEC] reset_passwords -> compromised accounts")
    print(f"  [EXEC] notify_management -> CISO")
    print(f"\n  Actions planned: {len(actions)} (dry-run mode)")

    return {"actions": actions}


@_timed("Metrics Recording")
def step_metrics() -> dict:
    """Step 5: Record incident metrics."""
    print("\n" + "=" * 60)
    print("  STEP 5/5: SOC-METRICS-TRACKER -- Incident Metrics")
    print("=" * 60)

    metrics = {
        "incident_id": "IR-2026-0912",
        "category": "ransomware",
        "severity": "critical",
        "ttd_minutes": 8,
        "ttr_minutes": 22,
        "data_loss": True,
        "exfil_mb": 487,
        "hosts_affected": 3,
    }

    for k, v in metrics.items():
        print(f"  {k}: {v}")

    return metrics


def main() -> None:
    print(BANNER)

    triage = step_evtx_scan()
    yara = step_yara_rules()
    pcap = step_pcap_analysis()
    contain = step_containment(triage["compromised_hosts"], pcap["c2_servers"])
    metrics = step_metrics()

    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)

    benchmarks = {
        "evtx_triage_ms": triage["_benchmark_ms"],
        "yara_generation_ms": yara["_benchmark_ms"],
        "pcap_analysis_ms": pcap["_benchmark_ms"],
        "containment_ms": contain["_benchmark_ms"],
        "metrics_ms": metrics["_benchmark_ms"],
    }
    total_ms = sum(benchmarks.values())

    report = {
        "pipeline": "ransomware-triage",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "incident_id": metrics["incident_id"],
        "benchmarks": benchmarks,
        "total_pipeline_ms": round(total_ms, 1),
    }

    report_path = output_dir / "ransomware_triage_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n{'=' * 80}")
    print("  RANSOMWARE TRIAGE PIPELINE COMPLETE")
    print(f"{'=' * 80}")
    print(f"  Incident:       {metrics['incident_id']}")
    print(f"  Hosts affected: {len(triage['compromised_hosts'])}")
    print(f"  Data exfil:     {pcap['exfil_bytes'] / 1_000_000:.0f}MB")
    print(f"  YARA rules:     {len(yara['rules'])}")
    print(f"  Actions planned: {len(contain['actions'])}")
    print(f"  MTTD: {metrics['ttd_minutes']}min | MTTR: {metrics['ttr_minutes']}min")
    print(f"\n  Pipeline benchmarks:")
    for stage, ms in benchmarks.items():
        print(f"    {stage}: {ms:.1f}ms")
    print(f"    TOTAL: {total_ms:.1f}ms")
    print(f"\n  Report: {report_path}")
    print(f"{'=' * 80}\n")


if __name__ == "__main__":
    main()
