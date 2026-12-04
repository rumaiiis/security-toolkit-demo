#!/usr/bin/env python3
"""
Pipeline Benchmark Runner

Runs all integration pipelines, collects timing data, and generates
a benchmark summary with comparison across runs.

Usage:
    python -m workflows.benchmark
    python -m workflows.benchmark --pipelines ransomware cloud
    python -m workflows.benchmark --compare output/benchmark_history.json
"""
import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _suppress_print(func):
    """Run a function with stdout suppressed (capture benchmark without noise)."""
    def wrapper(*args, **kwargs):
        devnull = open(os.devnull, "w")
        old_stdout = sys.stdout
        sys.stdout = devnull
        try:
            result = func(*args, **kwargs)
        finally:
            sys.stdout = old_stdout
            devnull.close()
        return result
    return wrapper


def _run_pipeline(name: str, main_func) -> dict:
    """Run a single pipeline and return benchmark data."""
    start = time.monotonic()
    quiet_main = _suppress_print(main_func)
    quiet_main()
    elapsed = (time.monotonic() - start) * 1000

    return {
        "pipeline": name,
        "total_ms": round(elapsed, 1),
        "status": "pass",
    }


def _load_pipelines() -> dict:
    """Dynamically import available pipeline modules."""
    pipelines = {}

    try:
        from workflows.phishing_to_intel import main as phishing_main
        pipelines["phishing-to-intel"] = phishing_main
    except ImportError:
        pass

    try:
        from workflows.evtx_to_sentinel import main as evtx_main
        pipelines["evtx-to-sentinel"] = evtx_main
    except ImportError:
        pass

    try:
        from workflows.full_incident_pipeline import main as incident_main
        pipelines["full-incident"] = incident_main
    except ImportError:
        pass

    try:
        from workflows.ransomware_triage import main as ransom_main
        pipelines["ransomware-triage"] = ransom_main
    except ImportError:
        pass

    try:
        from workflows.cloud_compromise_investigation import main as cloud_main
        pipelines["cloud-compromise"] = cloud_main
    except ImportError:
        pass

    try:
        from workflows.insider_threat_investigation import run_pipeline as insider_main
        pipelines["insider-threat"] = insider_main
    except ImportError:
        pass

    try:
        from workflows.supply_chain_attack import run_pipeline as supply_main
        pipelines["supply-chain"] = supply_main
    except ImportError:
        pass

    return pipelines


def _build_comparison(current: dict, history: list[dict]) -> str:
    """Build comparison table against previous runs."""
    if not history:
        return "  No previous runs to compare against.\n"

    last = history[-1]
    lines = [
        f"  {'Pipeline':<30s} {'Current':>10s} {'Previous':>10s} {'Delta':>10s}",
        f"  {'-' * 62}",
    ]

    last_map = {r["pipeline"]: r["total_ms"] for r in last.get("results", [])}

    for result in current["results"]:
        name = result["pipeline"]
        cur_ms = result["total_ms"]
        prev_ms = last_map.get(name)
        if prev_ms is not None:
            delta = cur_ms - prev_ms
            sign = "+" if delta > 0 else ""
            lines.append(f"  {name:<30s} {cur_ms:>8.1f}ms {prev_ms:>8.1f}ms {sign}{delta:>7.1f}ms")
        else:
            lines.append(f"  {name:<30s} {cur_ms:>8.1f}ms {'n/a':>10s} {'n/a':>10s}")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Pipeline Benchmark Runner")
    parser.add_argument("--pipelines", nargs="*",
                        help="Run only specific pipelines (by name)")
    parser.add_argument("--compare", metavar="FILE",
                        help="Compare against previous benchmark history file")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON only")
    args = parser.parse_args()

    available = _load_pipelines()

    if args.pipelines:
        selected = {}
        for name in args.pipelines:
            matches = [k for k in available if name.lower() in k.lower()]
            if matches:
                selected[matches[0]] = available[matches[0]]
            else:
                print(f"  Warning: pipeline '{name}' not found, skipping")
        pipelines = selected
    else:
        pipelines = available

    if not pipelines:
        print("No pipelines found.")
        sys.exit(1)

    if not args.json:
        print("\n" + "=" * 70)
        print("  PIPELINE BENCHMARK RUNNER")
        print("=" * 70)
        print(f"  Pipelines: {len(pipelines)}")
        print(f"  Timestamp: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
        print("=" * 70)

    results = []
    for name, main_func in pipelines.items():
        if not args.json:
            print(f"\n  Running: {name}...", end=" ", flush=True)
        try:
            result = _run_pipeline(name, main_func)
            results.append(result)
            if not args.json:
                print(f"{result['total_ms']:.1f}ms")
        except Exception as exc:
            results.append({
                "pipeline": name,
                "total_ms": 0,
                "status": "fail",
                "error": str(exc),
            })
            if not args.json:
                print(f"FAIL ({exc})")

    total = sum(r["total_ms"] for r in results)
    passed = sum(1 for r in results if r["status"] == "pass")
    failed = len(results) - passed

    benchmark = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "results": results,
        "summary": {
            "total_ms": round(total, 1),
            "pipelines_run": len(results),
            "passed": passed,
            "failed": failed,
        },
    }

    if args.json:
        print(json.dumps(benchmark, indent=2))
        return

    print(f"\n{'=' * 70}")
    print("  BENCHMARK RESULTS")
    print(f"{'=' * 70}")
    print(f"  {'Pipeline':<30s} {'Time':>10s} {'Status':>8s}")
    print(f"  {'-' * 50}")
    for r in results:
        status = "PASS" if r["status"] == "pass" else "FAIL"
        print(f"  {r['pipeline']:<30s} {r['total_ms']:>8.1f}ms {status:>8s}")
    print(f"  {'-' * 50}")
    print(f"  {'TOTAL':<30s} {total:>8.1f}ms {passed}/{len(results)} pass")

    if args.compare:
        compare_path = Path(args.compare)
        if compare_path.exists():
            with open(compare_path) as f:
                history = json.load(f)
            print(f"\n  Comparison vs previous run:")
            print(_build_comparison(benchmark, history))
        else:
            print(f"\n  History file not found: {compare_path}")

    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)

    history_path = output_dir / "benchmark_history.json"
    history = []
    if history_path.exists():
        with open(history_path) as f:
            history = json.load(f)
    history.append(benchmark)
    with open(history_path, "w") as f:
        json.dump(history, f, indent=2)

    print(f"\n  History saved: {history_path}")
    print(f"{'=' * 70}\n")


if __name__ == "__main__":
    main()
