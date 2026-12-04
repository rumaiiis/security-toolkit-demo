#!/usr/bin/env python3
"""
Insider Threat Investigation Pipeline Demo

Demonstrates an insider threat investigation workflow:
1. log-source-monitor -> detect anomalous volume patterns from user workstation
2. evtx-triage -> scan endpoint logs for data staging and exfil indicators
3. network-pcap-analyzer -> identify bulk file transfers and USB activity
4. honeypot-logger -> check if the user probed internal honeypots
5. soc-metrics-tracker -> record investigation timeline and metrics

Uses synthetic data throughout. All IPs are RFC 5737 documentation ranges.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path


BANNER = """
================================================================================
  INSIDER THREAT INVESTIGATION PIPELINE
================================================================================
  log-source-monitor --> evtx-triage --> network-pcap-analyzer -->
  honeypot-logger --> soc-metrics-tracker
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


def step_log_source_anomaly() -> dict:
    """Detect anomalous log volume from a user workstation."""
    print("\n[1/5] log-source-monitor: checking volume anomalies...")

    return {
        "source": "workstation-fin-034.corp.test",
        "user": "jdoe",
        "department": "Finance",
        "normal_avg_events_per_hour": 420,
        "current_events_per_hour": 2847,
        "z_score": 4.2,
        "anomaly_type": "volume_spike",
        "spike_start": "2025-01-15T22:14:00Z",
        "affected_log_types": [
            "file_access",
            "usb_device_connect",
            "print_job",
        ],
        "alert_severity": "high",
    }


def step_evtx_triage(anomaly: dict) -> dict:
    """Triage endpoint events for data staging."""
    print(f"\n[2/5] evtx-triage: scanning {anomaly['source']}...")

    return {
        "host": anomaly["source"],
        "events_analyzed": 2847,
        "findings": [
            {
                "event_id": 4663,
                "description": "Mass file access in \\\\fileserver.corp.test\\finance\\quarterly-reports",
                "count": 312,
                "technique": "T1005",
                "tactic": "Collection",
            },
            {
                "event_id": 6416,
                "description": "USB storage device connected: SanDisk Ultra 128GB",
                "count": 1,
                "technique": "T1052.001",
                "tactic": "Exfiltration",
            },
            {
                "event_id": 307,
                "description": "Print jobs: 47 documents printed in 2-hour window",
                "count": 47,
                "technique": "T1491",
                "tactic": "Collection",
            },
            {
                "event_id": 4688,
                "description": "7zip.exe compressing files in C:\\Users\\jdoe\\staging",
                "count": 3,
                "technique": "T1560.001",
                "tactic": "Collection",
            },
        ],
        "risk_score": 82,
        "timeline_start": "2025-01-15T22:14:00Z",
        "timeline_end": "2025-01-16T00:31:00Z",
    }


def step_network_analysis(anomaly: dict) -> dict:
    """Analyze network traffic for bulk transfers."""
    print(f"\n[3/5] network-pcap-analyzer: analyzing traffic from {anomaly['source']}...")

    return {
        "source_ip": "10.20.30.34",
        "total_bytes_out": 487_291_648,
        "connections": [
            {
                "dst_ip": "198.51.100.88",
                "dst_port": 443,
                "bytes_out": 412_000_000,
                "protocol": "HTTPS",
                "sni": "drive.personal-cloud.test",
                "sessions": 14,
                "duration_minutes": 47,
                "assessment": "Bulk upload to personal cloud storage",
            },
            {
                "dst_ip": "203.0.113.22",
                "dst_port": 22,
                "bytes_out": 75_291_648,
                "protocol": "SFTP",
                "sessions": 3,
                "duration_minutes": 12,
                "assessment": "File transfer to external server",
            },
        ],
        "dns_queries_suspicious": [
            "drive.personal-cloud.test",
            "upload.external-storage.test",
        ],
        "exfil_confidence": 0.91,
    }


def step_honeypot_check(anomaly: dict) -> dict:
    """Check if the user probed internal honeypots."""
    print(f"\n[4/5] honeypot-logger: checking sessions from {anomaly['user']}...")

    return {
        "user_ip": "10.20.30.34",
        "honeypot_hits": [
            {
                "honeypot": "ssh-honey-fin.corp.test",
                "port": 22,
                "timestamp": "2025-01-15T21:48:00Z",
                "action": "SSH login attempt with jdoe credentials",
                "note": "Pre-dates the exfil activity by 26 minutes",
            },
            {
                "honeypot": "smb-honey-dc.corp.test",
                "port": 445,
                "timestamp": "2025-01-15T21:55:00Z",
                "action": "SMB share enumeration",
                "note": "Probed fake admin shares",
            },
        ],
        "assessment": "Reconnaissance before data staging",
    }


def step_record_metrics(timeline: dict) -> dict:
    """Record investigation metrics."""
    print("\n[5/5] soc-metrics-tracker: recording investigation metrics...")

    return {
        "incident_id": "INS-2025-0034",
        "classification": "Insider Threat - Data Exfiltration",
        "severity": "HIGH",
        "detection_time": "2025-01-15T22:19:00Z",
        "investigation_start": "2025-01-15T22:25:00Z",
        "containment_time": "2025-01-16T00:45:00Z",
        "mttd_minutes": 5,
        "mttr_minutes": 140,
        "data_at_risk_gb": 0.46,
        "tools_used": [
            "log-source-monitor",
            "evtx-triage",
            "network-pcap-analyzer",
            "honeypot-logger",
            "soc-metrics-tracker",
        ],
        "mitre_techniques": [
            "T1005",
            "T1052.001",
            "T1560.001",
            "T1567.002",
        ],
    }


def run_pipeline(output_dir: str = "output") -> dict:
    """Execute the full insider threat investigation pipeline."""
    print(BANNER)
    print(f"  Started: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")

    results = {}

    with _timed("log-source-monitor") as t:
        results["anomaly"] = step_log_source_anomaly()
    print(f"      Anomaly: z-score {results['anomaly']['z_score']} on {results['anomaly']['source']}")

    with _timed("evtx-triage") as t:
        results["triage"] = step_evtx_triage(results["anomaly"])
    print(f"      Findings: {len(results['triage']['findings'])}, risk score: {results['triage']['risk_score']}")

    with _timed("network-pcap-analyzer") as t:
        results["network"] = step_network_analysis(results["anomaly"])
    print(f"      Exfil bytes: {results['network']['total_bytes_out']:,}")

    with _timed("honeypot-logger") as t:
        results["honeypot"] = step_honeypot_check(results["anomaly"])
    print(f"      Honeypot hits: {len(results['honeypot']['honeypot_hits'])}")

    with _timed("soc-metrics-tracker") as t:
        results["metrics"] = step_record_metrics(results)
    print(f"      Incident: {results['metrics']['incident_id']}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    out_file = out / "insider_threat_investigation.json"
    out_file.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")

    print(f"\n  Results: {out_file}")
    print("=" * 80)

    return results


if __name__ == "__main__":
    run_pipeline()
