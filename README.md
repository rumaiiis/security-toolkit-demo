# security-toolkit-demo

[![CI](https://github.com/rumaiiis/security-toolkit-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/security-toolkit-demo/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/security-toolkit-demo/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/security-toolkit-demo/actions/workflows/codeql.yml)

Shows how the individual security tools connect end-to-end. Three pipelines, each wiring multiple repos together the way they'd run during a real incident.

## Pipelines

### Phishing to intel

`workflows/phishing_to_intel.py`

Phishing email comes in, IOCs come out enriched.

```
phish-analyzer  -->  threat-intel-aggregator  -->  STIX 2.1 bundle
(extract IOCs)      (enrich via URLhaus,           (ready for TIP
                     ThreatFox, Feodo)              import)
```

### EVTX to ATT&CK coverage

`workflows/evtx_to_sentinel.py`

Triage endpoint logs, map what you detected to ATT&CK, see where you have gaps.

```
evtx-triage  -->  sentinel-coverage-dashboard  -->  ATT&CK Navigator layer
(parse + detect)   (map to techniques,              (visual coverage
                    find gaps)                        map)
```

### Full incident response

`workflows/full_incident_pipeline.py`

End-to-end: from initial phish through to metrics. Six tools chained together.

```
phish-analyzer --> threat-intel-aggregator --> evtx-triage -->
yara-forge --> ir-playbook-runner --> soc-metrics-tracker
```

1. Extract IOCs from phishing email
2. Enrich against threat feeds
3. Scan endpoint logs for related activity
4. Generate YARA rules from artifacts
5. Execute response playbook (dry-run)
6. Record incident metrics (MTTD/MTTR)

## Sample output

```text
$ python3 workflows/full_incident_pipeline.py

=== Full Incident Response Pipeline ===
Using synthetic data throughout.

Stage 1/6: Phishing Analysis (phish-analyzer)          [DONE]  1.2s
  -> Extracted 4 IOCs: 2 URLs, 1 IP, 1 domain
  -> Verdict: malicious (confidence: high)

Stage 2/6: Threat Intel Enrichment (threat-intel)       [DONE]  2.1s
  -> URLhaus: 1 match (malware_download)
  -> ThreatFox: 1 match (Emotet C2)
  -> STIX bundle: 6 indicators written

Stage 3/6: Endpoint Log Triage (evtx-triage)           [DONE]  1.8s
  -> 1,247 events parsed, 23 detections
  -> ATT&CK: T1059.001, T1547.001, T1003.001

Stage 4/6: YARA Rule Generation (yara-forge)            [DONE]  0.9s
  -> Generated 2 rules from extracted artifacts
  -> Quality: B+ (specificity: good, metadata: complete)

Stage 5/6: IR Playbook Execution (ir-playbook-runner)   [DONE]  0.4s
  -> Playbook: phishing-response (dry-run)
  -> Steps: 4 completed, 1 skipped

Stage 6/6: Metrics Recording (soc-metrics-tracker)      [DONE]  0.3s
  -> MTTD: 12 min | MTTR: 47 min | SLA: met

Pipeline complete: 6/6 stages passed | Total: 6.7s
Artifacts saved to output/
```

## Run it

```bash
git clone https://github.com/rumaiiis/security-toolkit-demo.git
cd security-toolkit-demo

python3 workflows/phishing_to_intel.py
python3 workflows/evtx_to_sentinel.py
python3 workflows/full_incident_pipeline.py
```

Output goes to `output/`. All data is synthetic. For real analysis, install the individual tools and point them at real data.

## Tools in the ecosystem

| Tool | What it does |
|------|-------------|
| [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) | Phishing email triage, header analysis, IOC extraction |
| [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) | Multi-feed IOC aggregation, STIX 2.1 export |
| [evtx-triage](https://github.com/rumaiiis/evtx-triage) | Windows event log triage with detection rules |
| [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) | ATT&CK coverage mapping for Sentinel analytics rules |
| [yara-forge](https://github.com/rumaiiis/yara-forge) | YARA rule generation, validation, quality scoring |
| [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) | YAML-based IR playbooks with dry-run mode |
| [soc-metrics-tracker](https://github.com/rumaiiis/soc-metrics-tracker) | MTTD, MTTR, false positive rate tracking |
| [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) | AWS security audit with CIS mapping |
| [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) | PCAP analysis, C2 beacon and exfil detection |
| [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) | Entra ID security posture assessment |

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

## Docker

```bash
docker build -t rumaiiis/security-toolkit-demo .
docker run --rm rumaiiis/security-toolkit-demo
```
