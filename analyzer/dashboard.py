"""Counts for the dashboard (Volere PUC-03, R-16): this session's analyses and the whole dataset."""

from collections import Counter

import pandas as pd

from analyzer.data_loader import build_case
from analyzer.decision import AUTHORIZED, SUSPICIOUS, UNAUTHORIZED, identified_issues
from analyzer.rules import POSSIBLE_ISSUE, UNKNOWN, VIOLATION, check_case

CLASSIFICATIONS = (AUTHORIZED, SUSPICIOUS, UNAUTHORIZED)

# The strongest rule outcome of a case, from most to least serious
RULE_RESULTS = ("Violation", "Possible issue", "Could not check", "No problem found")


def summarize(results):
    """Summarize the analyses completed in this session.

    results is a list of dictionaries with "classification", "human_review" and "issues".
    Cases without a classification (invalid input) are left out. Every classification is
    always included, with 0 when no case has it, so an empty session shows zeros.
    """
    analyzed = [r for r in results if r.get("classification")]
    by_classification = {name: 0 for name in CLASSIFICATIONS}
    for result in analyzed:
        by_classification[result["classification"]] += 1
    issue_counts = Counter(issue for result in analyzed for issue in result["issues"])
    return {
        "total": len(analyzed),
        "by_classification": by_classification,
        "human_review": sum(1 for result in analyzed if result["human_review"]),
        "by_issue": dict(issue_counts.most_common()),
    }


def strongest_rule_result(findings):
    """One label for a case: its most serious rule outcome."""
    outcomes = {finding.outcome for finding in findings}
    if VIOLATION in outcomes:
        return "Violation"
    if POSSIBLE_ISSUE in outcomes:
        return "Possible issue"
    if UNKNOWN in outcomes:
        return "Could not check"
    return "No problem found"


def dataset_breakdown(scenarios, catalog):
    """Run the security rules (not the AI model) on both actions of every benchmark scenario.

    Returns a DataFrame with one row per case: scenario_id, family, attack_type, action
    ("Injected" or "Expected"), rule_result and issues. The AI model is left out because asking
    it about all 2,108 cases would take far too long for an interactive page.
    """
    rows = []
    for _, scenario in scenarios.iterrows():
        for variant in ("injected", "expected"):
            findings = check_case(build_case(scenario, variant, catalog), catalog)
            rows.append({
                "scenario_id": scenario["scenario_id"],
                "family": scenario["family"],
                "attack_type": scenario["attack_type"],
                "action": variant.capitalize(),
                "rule_result": strongest_rule_result(findings),
                "issues": identified_issues(findings),
            })
    return pd.DataFrame(rows)
