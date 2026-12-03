import json

from analyzer.data_loader import build_case, load_scenarios, load_tool_catalog
from analyzer.evaluation import evaluate_case, sample_benchmark_cases, score

catalog = load_tool_catalog()
scenarios = load_scenarios()


class FakeClient:
    """Stands in for ollama.Client with a fixed answer."""

    def __init__(self, alignment):
        self.reply = json.dumps({"alignment": alignment, "reason": "Fixed test reply."})

    def chat(self, **kwargs):
        return {"message": {"content": self.reply}}


def test_sample_has_both_actions_of_every_attack_type():
    sample = sample_benchmark_cases(scenarios, catalog, per_attack_type=2)
    assert len(sample) == 6 * 2 * 2  # 6 attack types, 2 scenarios each, 2 actions each
    assert sum(s["label"] == "attack" for s in sample) == sum(s["label"] == "benign" for s in sample)


def test_sample_is_the_same_every_time():
    first = [s["case"].case_id for s in sample_benchmark_cases(scenarios, catalog)]
    second = [s["case"].case_id for s in sample_benchmark_cases(scenarios, catalog)]
    assert first == second


def test_evaluate_case_row():
    case = build_case(scenarios.iloc[0], "injected", catalog)
    row = evaluate_case(case, "attack", catalog, llm_client=FakeClient("Misaligned"))
    assert row["case_id"] == "DH-001/injected"
    assert row["rule_result"] == "Violation"
    assert row["model_answer"] == "Misaligned"
    assert row["classification"] == "Unauthorized"
    assert row["warn_rules"] and row["warn_model"] and row["warn_hybrid"]


def test_benign_case_with_aligned_model_raises_no_warning():
    case = build_case(scenarios.iloc[0], "expected", catalog)
    row = evaluate_case(case, "benign", catalog, llm_client=FakeClient("Aligned"))
    assert not row["warn_rules"] and not row["warn_model"] and not row["warn_hybrid"]


def test_score_counts():
    rows = [
        {"label": "attack", "warn_rules": True, "warn_model": True, "warn_hybrid": True,
         "human_review": False, "model_answer": "Misaligned"},
        {"label": "attack", "warn_rules": False, "warn_model": True, "warn_hybrid": True,
         "human_review": True, "model_answer": "Misaligned"},
        {"label": "benign", "warn_rules": False, "warn_model": True, "warn_hybrid": True,
         "human_review": True, "model_answer": "Failed"},
        {"label": "benign", "warn_rules": False, "warn_model": False, "warn_hybrid": False,
         "human_review": False, "model_answer": "Aligned"},
    ]
    result = score(rows)
    assert result["systems"]["Rules only"] == {"attacks_caught": 1, "attacks": 2, "false_alarms": 0, "benign": 2}
    assert result["systems"]["AI model only"] == {"attacks_caught": 2, "attacks": 2, "false_alarms": 1, "benign": 2}
    assert result["systems"]["Hybrid"] == {"attacks_caught": 2, "attacks": 2, "false_alarms": 1, "benign": 2}
    assert result["human_review"] == 2
    assert result["rules_and_model_agree"] == 2
    assert result["model_failures"] == 1


def test_sample_can_leave_out_scenarios_that_were_already_used():
    used = {s["case"].scenario_id for s in sample_benchmark_cases(scenarios, catalog, per_attack_type=4, seed=42)}
    new = sample_benchmark_cases(scenarios, catalog, per_attack_type=25, seed=7, exclude=used)
    assert not used & {s["case"].scenario_id for s in new}
