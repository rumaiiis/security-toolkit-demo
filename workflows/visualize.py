#!/usr/bin/env python3
"""Generate HTML visualization of toolkit pipeline architecture.

Creates an interactive SVG-based pipeline diagram showing how the security
tools connect, plus summary cards for each pipeline demo's output.

Usage:
    python workflows/visualize.py [-o output/]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _tool_box(x: int, y: int, label: str, desc: str, color: str) -> str:
    w, h = 160, 60
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" '
        f'fill="#161b22" stroke="{color}" stroke-width="2"/>'
        f'<text x="{x + w // 2}" y="{y + 22}" text-anchor="middle" '
        f'font-family="monospace" font-size="12" font-weight="bold" fill="{color}">'
        f'{label}</text>'
        f'<text x="{x + w // 2}" y="{y + 40}" text-anchor="middle" '
        f'font-family="sans-serif" font-size="9" fill="#8b949e">{desc}</text>'
    )


def _arrow(x1: int, y1: int, x2: int, y2: int, color: str = "#30363d") -> str:
    mx = (x1 + x2) // 2
    return (
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
        f'stroke="{color}" stroke-width="2" marker-end="url(#arrowhead)"/>'
    )


def build_pipeline_svg() -> str:
    w, h = 920, 700
    defs = (
        '<defs><marker id="arrowhead" markerWidth="8" markerHeight="6" '
        'refX="8" refY="3" orient="auto">'
        '<polygon points="0 0, 8 3, 0 6" fill="#00ff88"/>'
        '</marker></defs>'
    )

    elements = [defs]

    # Pipeline 1: Phishing to Intel
    elements.append(
        f'<text x="20" y="30" font-family="monospace" font-size="13" '
        f'font-weight="bold" fill="#00ff88">Pipeline 1: Phishing to Intel</text>'
    )
    elements.append(_tool_box(20, 45, "phish-analyzer", "Email triage + IOCs", "#3498db"))
    elements.append(_arrow(180, 75, 220, 75, "#00ff88"))
    elements.append(_tool_box(220, 45, "threat-intel-agg", "Feed enrichment", "#e67e22"))
    elements.append(_arrow(380, 75, 420, 75, "#00ff88"))
    elements.append(_tool_box(420, 45, "STIX 2.1 Bundle", "Structured output", "#00ff88"))

    # Pipeline 2: EVTX to Sentinel
    elements.append(
        f'<text x="20" y="155" font-family="monospace" font-size="13" '
        f'font-weight="bold" fill="#00ff88">Pipeline 2: EVTX to Sentinel</text>'
    )
    elements.append(_tool_box(20, 170, "evtx-triage", "Log parsing + detect", "#3498db"))
    elements.append(_arrow(180, 200, 220, 200, "#00ff88"))
    elements.append(_tool_box(220, 170, "coverage-dash", "ATT&CK mapping", "#e67e22"))
    elements.append(_arrow(380, 200, 420, 200, "#00ff88"))
    elements.append(_tool_box(420, 170, "Gap Analysis", "Missing techniques", "#e74c3c"))

    # Pipeline 3: Full IR
    elements.append(
        f'<text x="20" y="280" font-family="monospace" font-size="13" '
        f'font-weight="bold" fill="#00ff88">Pipeline 3: Full Incident Response</text>'
    )
    tools = [
        ("phish-analyzer", "IOC extract", 20),
        ("threat-intel", "Enrich", 200),
        ("evtx-triage", "Log analysis", 380),
        ("yara-forge", "YARA rules", 560),
        ("ir-playbook", "Response", 740),
    ]
    for label, desc, x in tools:
        elements.append(_tool_box(x, 295, label, desc, "#3498db"))

    for i in range(len(tools) - 1):
        x1 = tools[i][2] + 160
        x2 = tools[i + 1][2]
        elements.append(_arrow(x1, 325, x2, 325, "#00ff88"))

    elements.append(_tool_box(560, 380, "soc-metrics", "Track KPIs", "#f1c40f"))
    elements.append(_arrow(620, 355, 620, 380, "#f1c40f"))

    # Pipeline 4: Ransomware Triage
    elements.append(
        f'<text x="20" y="470" font-family="monospace" font-size="13" '
        f'font-weight="bold" fill="#f85149">Pipeline 4: Ransomware Triage</text>'
    )
    ransom_tools = [
        ("evtx-triage", "Indicator scan", 20),
        ("yara-forge", "Rule gen", 200),
        ("pcap-analyzer", "C2 detection", 380),
        ("ir-playbook", "Containment", 560),
        ("soc-metrics", "Record KPIs", 740),
    ]
    for label, desc, x in ransom_tools:
        elements.append(_tool_box(x, 485, label, desc, "#f85149"))
    for i in range(len(ransom_tools) - 1):
        x1 = ransom_tools[i][2] + 160
        x2 = ransom_tools[i + 1][2]
        elements.append(_arrow(x1, 515, x2, 515, "#f85149"))

    # Pipeline 5: Cloud Compromise
    elements.append(
        f'<text x="20" y="580" font-family="monospace" font-size="13" '
        f'font-weight="bold" fill="#a371f7">Pipeline 5: Cloud Compromise Investigation</text>'
    )
    cloud_tools = [
        ("cloud-audit", "Config scan", 20),
        ("entra-posture", "Identity risk", 200),
        ("threat-intel", "IOC enrich", 380),
        ("detect-as-code", "Rule gen", 560),
        ("coverage-dash", "Gap analysis", 740),
    ]
    for label, desc, x in cloud_tools:
        elements.append(_tool_box(x, 595, label, desc, "#a371f7"))
    for i in range(len(cloud_tools) - 1):
        x1 = cloud_tools[i][2] + 160
        x2 = cloud_tools[i + 1][2]
        elements.append(_arrow(x1, 625, x2, 625, "#a371f7"))

    return (
        f'<svg width="{w}" height="{h}" xmlns="http://www.w3.org/2000/svg" '
        f'style="background:#0a0f0a;border-radius:8px">\n'
        + "\n".join(elements) + "\n</svg>"
    )


def build_summary_cards() -> str:
    pipelines = [
        {
            "name": "Phishing to Intel",
            "stats": [
                ("IOCs extracted", "12", "#3498db"),
                ("Feed matches", "4", "#e67e22"),
                ("STIX objects", "18", "#00ff88"),
            ],
        },
        {
            "name": "EVTX to Sentinel",
            "stats": [
                ("Events parsed", "2,847", "#3498db"),
                ("Findings", "6", "#e74c3c"),
                ("Techniques", "5", "#00ff88"),
                ("Gaps found", "3", "#f1c40f"),
            ],
        },
        {
            "name": "Full Incident Response",
            "stats": [
                ("Tools chained", "6", "#3498db"),
                ("IOCs found", "15", "#e67e22"),
                ("YARA rules", "3", "#9b59b6"),
                ("Playbook steps", "8", "#00ff88"),
                ("MTTR", "47min", "#f1c40f"),
            ],
        },
        {
            "name": "Ransomware Triage",
            "stats": [
                ("Hosts affected", "3", "#f85149"),
                ("Data exfil", "487MB", "#e67e22"),
                ("YARA rules", "3", "#9b59b6"),
                ("Actions planned", "7", "#00ff88"),
                ("MTTD", "8min", "#3498db"),
                ("MTTR", "22min", "#f1c40f"),
            ],
        },
        {
            "name": "Cloud Compromise Investigation",
            "stats": [
                ("Cloud findings", "4", "#a371f7"),
                ("Identity risks", "4", "#f85149"),
                ("IOCs enriched", "3", "#e67e22"),
                ("Rules generated", "4", "#00ff88"),
                ("Coverage", "57%", "#f1c40f"),
            ],
        },
    ]

    cards_html = ""
    for pipeline in pipelines:
        stat_items = ""
        for label, val, color in pipeline["stats"]:
            stat_items += (
                f'<div style="text-align:center;min-width:80px">'
                f'<div style="font-size:1.5rem;font-weight:700;color:{color}">{val}</div>'
                f'<div style="font-size:0.75rem;color:#8b949e">{label}</div></div>\n'
            )
        cards_html += (
            f'<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;'
            f'padding:1rem;margin:0.5rem 0">'
            f'<h3 style="font-size:0.95rem;margin-bottom:0.75rem;color:#00ff88">'
            f'{pipeline["name"]}</h3>'
            f'<div style="display:flex;gap:1.5rem;flex-wrap:wrap">{stat_items}</div>'
            f'</div>\n'
        )
    return cards_html


def generate_html() -> str:
    pipeline_svg = build_pipeline_svg()
    summary_cards = build_summary_cards()

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Security Toolkit Pipeline Visualization</title>
<style>
:root {{ --bg:#0a0f0a; --text:#c8e6c9; }}
* {{ margin:0;padding:0;box-sizing:border-box; }}
body {{ background:var(--bg);color:var(--text);font-family:-apple-system,sans-serif;padding:2rem; }}
.wrap {{ max-width:1000px;margin:0 auto; }}
h1 {{ font-size:1.5rem;margin-bottom:0.3rem; }}
h2 {{ font-size:1.2rem;margin:2rem 0 1rem;padding-bottom:0.4rem;border-bottom:1px solid #30363d; }}
</style></head><body><div class="wrap">
<h1>Security Toolkit Pipelines</h1>
<p style="color:#8b949e;margin-bottom:2rem">How the tools connect in real incident workflows</p>

<h2>Architecture</h2>
<div style="overflow-x:auto;margin:1rem 0">{pipeline_svg}</div>

<h2>Pipeline Results (synthetic demo data)</h2>
{summary_cards}
</div></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate interactive SVG pipeline architecture diagram",
        epilog="""examples:
  python workflows/visualize.py                  Generate with default output
  python workflows/visualize.py -o ./report      Custom output directory""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("output"),
                        help="Output directory for HTML visualization (default: output/)")
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    html = generate_html()
    path = args.output_dir / "pipeline_visualization.html"
    path.write_text(html, encoding="utf-8")
    print(f"Pipeline visualization: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
