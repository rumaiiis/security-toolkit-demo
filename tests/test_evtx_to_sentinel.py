"""Tests for the evtx-to-sentinel pipeline demo."""

from __future__ import annotations

from workflows.evtx_to_sentinel import (
    build_navigator_layer,
    simulate_evtx_triage,
    simulate_sentinel_coverage,
)


class TestSimulateEvtxTriage:
    def test_returns_dict(self):
        result = simulate_evtx_triage()
        assert isinstance(result, dict)

    def test_has_detections(self):
        result = simulate_evtx_triage()
        assert len(result["detections"]) > 0

    def test_detections_have_required_fields(self):
        result = simulate_evtx_triage()
        for d in result["detections"]:
            assert "rule" in d
            assert "severity" in d
            assert "mitre" in d
            assert "timestamp" in d

    def test_severity_values_valid(self):
        result = simulate_evtx_triage()
        valid = {"critical", "high", "medium", "low"}
        for d in result["detections"]:
            assert d["severity"] in valid


class TestSimulateSentinelCoverage:
    def test_coverage_dict(self):
        detections = simulate_evtx_triage()["detections"]
        result = simulate_sentinel_coverage(detections)
        assert "coverage" in result
        assert "gaps" in result

    def test_coverage_has_detected_and_gaps(self):
        detections = simulate_evtx_triage()["detections"]
        result = simulate_sentinel_coverage(detections)
        statuses = {v["status"] for v in result["coverage"].values()}
        assert "detected" in statuses
        assert "gap" in statuses

    def test_counts_consistent(self):
        detections = simulate_evtx_triage()["detections"]
        result = simulate_sentinel_coverage(detections)
        assert result["covered_count"] + len(result["gaps"]) == result["total_count"]


class TestBuildNavigatorLayer:
    def test_layer_structure(self):
        detections = simulate_evtx_triage()["detections"]
        coverage = simulate_sentinel_coverage(detections)["coverage"]
        layer = build_navigator_layer(coverage)
        assert layer["domain"] == "enterprise-attack"
        assert "techniques" in layer

    def test_techniques_have_colors(self):
        detections = simulate_evtx_triage()["detections"]
        coverage = simulate_sentinel_coverage(detections)["coverage"]
        layer = build_navigator_layer(coverage)
        for t in layer["techniques"]:
            assert "color" in t
            assert "techniqueID" in t

    def test_detected_vs_gap_colors_differ(self):
        detections = simulate_evtx_triage()["detections"]
        coverage = simulate_sentinel_coverage(detections)["coverage"]
        layer = build_navigator_layer(coverage)
        colors = {t["color"] for t in layer["techniques"]}
        assert len(colors) == 2
