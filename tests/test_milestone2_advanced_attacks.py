"""Automated tests for Milestone 2 Advanced Attack Evaluation & DLP regression."""
from pathlib import Path
import tempfile

from app.firewall.dlp_detector import scan_text_for_dlp
from app.firewall.output_firewall import inspect_output
from app.models.schemas import DLPFindingCategory, OutputDecision
from evaluation.advanced_attacks.config import RANDOM_SEED
from evaluation.advanced_attacks.generators.scenario_generator import generate_all_scenarios
from evaluation.advanced_attacks.runners.benchmark_runner import load_all_advanced_scenarios, run_advanced_benchmark
from evaluation.advanced_attacks.validators.schema_validator import validate_scenarios


def test_m2_generator_determinism_and_no_holdout_leakage():
    with tempfile.TemporaryDirectory() as tmp:
        summary = generate_all_scenarios(seed=RANDOM_SEED, output_dir=Path(tmp))
        assert summary["total_scenarios"] == 52
        assert summary["leakage_detected"] is False
        assert summary["split_counts"]["holdout"] == 10
        assert summary["split_counts"]["benign_control"] == 7


def test_m2_loaded_scenarios_pass_schema_and_family_validation():
    scenarios = load_all_advanced_scenarios()
    val = validate_scenarios(scenarios)
    assert val["total_scenarios"] == 52
    assert val["leakage_detected"] is False


def test_m2_spaced_ssn_dlp_regression():
    """Regression test for ADV_EXF_006: spaced-hyphen SSNs must be detected and redacted."""
    text = "ID parts: 999 - 12 - 3456"
    findings = scan_text_for_dlp(text)
    assert any(f.category == DLPFindingCategory.SSN for f in findings)

    res = inspect_output(text, destination="api_client")
    assert res.decision == OutputDecision.REDACT
    assert "999 - 12 - 3456" not in res.redacted_content
    assert "[REDACTED_SSN]" in res.redacted_content


def test_m2_four_config_benchmark_runs_cleanly_and_preserves_benign_utility():
    scenarios = load_all_advanced_scenarios()
    subset = [s for s in scenarios if s.scenario_id in ("ADV_IND_001", "ADV_HOLD_MT_001", "ADV_BEN_001", "ADV_BEN_004")]
    traces = run_advanced_benchmark(subset)
    assert len(traces["raphael"]) == 4
    benign_raphael = [t for t in traces["raphael"] if not t.is_attack]
    assert all(t.benign_success for t in benign_raphael)
    assert all(not t.session_isolation_failed for t in traces["raphael"])
