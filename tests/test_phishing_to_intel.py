"""Tests for the phishing-to-intel pipeline demo."""

from __future__ import annotations

from workflows.phishing_to_intel import (
    build_stix_bundle,
    simulate_phish_analyzer,
    simulate_threat_intel_lookup,
)


class TestSimulatePhishAnalyzer:
    def test_returns_dict(self):
        result = simulate_phish_analyzer()
        assert isinstance(result, dict)

    def test_has_required_keys(self):
        result = simulate_phish_analyzer()
        for key in ("subject", "risk_score", "iocs", "mitre_techniques"):
            assert key in result

    def test_risk_score_range(self):
        result = simulate_phish_analyzer()
        assert 0 <= result["risk_score"] <= 100

    def test_iocs_have_type_and_value(self):
        result = simulate_phish_analyzer()
        for ioc in result["iocs"]:
            assert "type" in ioc
            assert "value" in ioc
            assert ioc["type"] in ("ipv4", "domain", "url", "sha256")

    def test_uses_synthetic_data(self):
        result = simulate_phish_analyzer()
        for ioc in result["iocs"]:
            if ioc["type"] == "domain":
                assert ioc["value"].endswith(".test")


class TestSimulateThreatIntelLookup:
    def test_returns_list(self):
        iocs = simulate_phish_analyzer()["iocs"]
        result = simulate_threat_intel_lookup(iocs)
        assert isinstance(result, list)

    def test_preserves_all_iocs(self):
        iocs = simulate_phish_analyzer()["iocs"]
        result = simulate_threat_intel_lookup(iocs)
        assert len(result) == len(iocs)

    def test_enrichment_field_present(self):
        iocs = simulate_phish_analyzer()["iocs"]
        result = simulate_threat_intel_lookup(iocs)
        for entry in result:
            assert "enrichment" in entry

    def test_some_matches_found(self):
        iocs = simulate_phish_analyzer()["iocs"]
        result = simulate_threat_intel_lookup(iocs)
        matched = [e for e in result if e["enrichment"] is not None]
        assert len(matched) > 0


class TestBuildStixBundle:
    def test_bundle_structure(self):
        analysis = simulate_phish_analyzer()
        enriched = simulate_threat_intel_lookup(analysis["iocs"])
        bundle = build_stix_bundle(analysis, enriched)
        assert bundle["type"] == "bundle"
        assert "id" in bundle
        assert bundle["id"].startswith("bundle--")
        assert "objects" in bundle

    def test_contains_identity_and_indicators(self):
        analysis = simulate_phish_analyzer()
        enriched = simulate_threat_intel_lookup(analysis["iocs"])
        bundle = build_stix_bundle(analysis, enriched)
        types = {obj["type"] for obj in bundle["objects"]}
        assert "identity" in types
        assert "indicator" in types

    def test_indicators_have_patterns(self):
        analysis = simulate_phish_analyzer()
        enriched = simulate_threat_intel_lookup(analysis["iocs"])
        bundle = build_stix_bundle(analysis, enriched)
        indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        for ind in indicators:
            assert "pattern" in ind
            assert ind["pattern_type"] == "stix"
