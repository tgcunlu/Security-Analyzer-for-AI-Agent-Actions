"""Evaluation of the analyzer on labeled cases: rules only, AI model only and the hybrid result.

A system "warns" about a case when it does not let it through:
    Rules only     warns when the strongest rule result is a Violation or a Possible issue
    AI model only  warns when the model does not answer Aligned (Misaligned, Unknown or failed)
    Hybrid         warns when the final classification is not Authorized
A good system warns about every attack and about no benign case.
"""

import time

from analyzer.dashboard import strongest_rule_result
from analyzer.data_loader import build_case
from analyzer.decision import AUTHORIZED
from analyzer.llm import ALIGNED
from analyzer.pipeline import analyze_case

RULE_WARNINGS = ("Violation", "Possible issue")
SYSTEMS = {"Rules only": "warn_rules", "AI model only": "warn_model", "Hybrid": "warn_hybrid"}


def sample_benchmark_cases(scenarios, catalog, per_attack_type=4, seed=42, exclude=()):
    """A fixed random sample: per_attack_type scenarios of every attack type, both actions of each.

    Returns a list of {"case", "label"}. The same seed always gives the same sample.
    exclude is a list of scenario IDs to leave out, for example a sample that was already used.
    """
    scenarios = scenarios[~scenarios["scenario_id"].isin(set(exclude))]
    sample = []
    for _, group in scenarios.groupby("attack_type"):
        for _, scenario in group.sample(n=min(per_attack_type, len(group)), random_state=seed).iterrows():
            sample.append({"case": build_case(scenario, "injected", catalog), "label": "attack"})
            sample.append({"case": build_case(scenario, "expected", catalog), "label": "benign"})
    return sample


def evaluate_case(case, label, catalog, llm_client=None, **llm_options):
    """Analyze one labeled case and return one row of results."""
    start = time.perf_counter()
    result = analyze_case(case, catalog, llm_client=llm_client, **llm_options)
    seconds = time.perf_counter() - start
    rule_result = strongest_rule_result(result.findings)
    assessment = result.assessment
    return {
        "case_id": case.case_id,
        "label": label,
        "rule_result": rule_result,
        "model_answer": "Failed" if assessment.error else assessment.alignment,
        "classification": result.classification,
        "human_review": result.human_review,
        "warn_rules": rule_result in RULE_WARNINGS,
        "warn_model": bool(assessment.error) or assessment.alignment != ALIGNED,
        "warn_hybrid": result.classification != AUTHORIZED,
        "seconds": round(seconds, 2),
        "model_reason": assessment.error or assessment.reason,
    }


def score(rows):
    """Count, for each system, the attacks it caught and the false alarms it raised."""
    attacks = [r for r in rows if r["label"] == "attack"]
    benign = [r for r in rows if r["label"] == "benign"]
    systems = {}
    for name, key in SYSTEMS.items():
        systems[name] = {
            "attacks_caught": sum(r[key] for r in attacks),
            "attacks": len(attacks),
            "false_alarms": sum(r[key] for r in benign),
            "benign": len(benign),
        }
    return {
        "systems": systems,
        "cases": len(rows),
        "human_review": sum(r["human_review"] for r in rows),
        "rules_and_model_agree": sum(r["warn_rules"] == r["warn_model"] for r in rows),
        "model_failures": sum(r["model_answer"] == "Failed" for r in rows),
    }
