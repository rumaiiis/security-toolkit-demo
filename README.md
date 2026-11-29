# security-toolkit-demo

[![CI](https://github.com/rumaiiis/security-toolkit-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/security-toolkit-demo/actions/workflows/ci.yml)

Integration demos showing how the security toolkit repos work together in real incident workflows.

## Pipelines

### Phishing-to-Intel Pipeline

**`workflows/phishing_to_intel.py`**

Demonstrates [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) + [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) working together:

1. **phish-analyzer** extracts IOCs from a suspicious email (URLs, domains, IPs, file hashes)
2. **threat-intel-aggregator** enriches those IOCs against URLhaus, ThreatFox, Feodo Tracker
3. Combined results exported as a **STIX 2.1** bundle

```
phish-analyzer --> threat-intel-aggregator --> STIX 2.1 Bundle
```

### EVTX-to-Sentinel Pipeline

**`workflows/evtx_to_sentinel.py`**

Demonstrates [evtx-triage](https://github.com/rumaiiis/evtx-triage) + [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) working together:

1. **evtx-triage** parses Windows event logs and detects suspicious patterns
2. **sentinel-coverage-dashboard** maps detections to MITRE ATT&CK
3. Gap analysis identifies where additional detection coverage is needed
4. Outputs an **ATT&CK Navigator** layer JSON

```
evtx-triage --> sentinel-coverage-dashboard --> ATT&CK Navigator Layer
```

### Full Incident Response Pipeline

**`workflows/full_incident_pipeline.py`**

End-to-end incident workflow using six tools:

1. **phish-analyzer** — extract IOCs from phishing email
2. **threat-intel-aggregator** — enrich IOCs against threat feeds
3. **evtx-triage** — scan endpoint logs for related activity
4. **yara-forge** — generate YARA rules from artifacts
5. **ir-playbook-runner** — execute response playbook (dry-run)
6. **soc-metrics-tracker** — record incident metrics (MTTD/MTTR)

```
phish-analyzer --> threat-intel-aggregator --> evtx-triage -->
yara-forge --> ir-playbook-runner --> soc-metrics-tracker
```

## Quick Start

```bash
# Clone
git clone https://github.com/rumaiiis/security-toolkit-demo.git
cd security-toolkit-demo

# Run any pipeline
python3 workflows/phishing_to_intel.py
python3 workflows/evtx_to_sentinel.py
python3 workflows/full_incident_pipeline.py
```

Outputs are written to `output/`.

## How It Works

Each pipeline uses **synthetic data** to demonstrate the integration pattern. The scripts simulate realistic inputs and outputs matching the actual tool interfaces. For real analysis, install the individual tools and point them at real data.

## Related Tools

| Tool | Description |
|------|-------------|
| [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) | Email phishing analysis with SPF/DKIM/DMARC validation |
| [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) | Multi-feed threat intelligence with STIX 2.1 export |
| [evtx-triage](https://github.com/rumaiiis/evtx-triage) | Windows event log parsing and suspicious pattern detection |
| [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) | MITRE ATT&CK coverage mapping for Sentinel rules |
| [yara-forge](https://github.com/rumaiiis/yara-forge) | YARA rule generation, validation, and quality scoring |
| [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) | Lightweight SOAR with YAML playbooks and dry-run mode |
| [soc-metrics-tracker](https://github.com/rumaiiis/soc-metrics-tracker) | SOC performance metrics (MTTD, MTTR, false positive rates) |
| [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) | Multi-cloud security auditing (AWS, Azure, GCP) |
| [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) | PCAP analysis with beaconing and DNS tunnel detection |
| [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) | Microsoft Entra ID security posture assessment |

## See Also

- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC aggregation from public feeds with weekly digest generation
- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage tool for Windows event log analysis
- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- YAML-based IR playbook execution with API integrations

## License

MIT
