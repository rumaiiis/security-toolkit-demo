"""Tests for the full incident response pipeline demo."""

from __future__ import annotations

from workflows.full_incident_pipeline import (
    step_evtx_triage,
    step_metrics_recording,
    step_phish_analysis,
    step_playbook_execution,
    step_threat_intel,
    step_yara_generation,
)


class TestStepPhishAnalysis:
    def test_returns_iocs(self):
        result = step_phish_analysis()
        assert len(result["iocs"]) > 0

    def test_synthetic_domains(self):
        result = step_phish_analysis()
        for ioc in result["iocs"]:
            if ioc["type"] == "domain":
                assert ioc["value"].endswith(".test")

    def test_has_affected_user(self):
        result = step_phish_analysis()
        assert "affected_user" in result


class TestStepThreatIntel:
    def test_matches_found(self):
        phish = step_phish_analysis()
        result = step_threat_intel(phish["iocs"])
        assert result["matches"] > 0

    def test_has_campaign(self):
        phish = step_phish_analysis()
        result = step_threat_intel(phish["iocs"])
        assert "campaign" in result


class TestStepEvtxTriage:
    def test_findings_returned(self):
        phish = step_phish_analysis()
        result = step_evtx_triage(phish["affected_user"], phish["iocs"])
        assert len(result["findings"]) > 0

    def test_compromised_hosts_identified(self):
        phish = step_phish_analysis()
        result = step_evtx_triage(phish["affected_user"], phish["iocs"])
        assert len(result["compromised_hosts"]) > 0


class TestStepYaraGeneration:
    def test_rules_generated(self):
        phish = step_phish_analysis()
        result = step_yara_generation(phish["iocs"])
        assert result["total"] > 0

    def test_rules_have_quality_scores(self):
        phish = step_phish_analysis()
        result = step_yara_generation(phish["iocs"])
        for rule in result["rules"]:
            assert 0 <= rule["quality_score"] <= 100


class TestStepPlaybookExecution:
    def test_dry_run_mode(self):
        result = step_playbook_execution(["WS-ACCT-07"], [])
        assert result["mode"] == "dry-run"

    def test_actions_planned(self):
        result = step_playbook_execution(["WS-ACCT-07", "DC01"], [])
        assert result["planned"] > 0


class TestStepMetrics:
    def test_incident_id_format(self):
        result = step_metrics_recording()
        assert result["incident_id"].startswith("IR-")

    def test_metrics_values(self):
        result = step_metrics_recording()
        assert result["ttd_minutes"] > 0
        assert result["ttr_minutes"] > 0
        assert result["true_positive"] is True
