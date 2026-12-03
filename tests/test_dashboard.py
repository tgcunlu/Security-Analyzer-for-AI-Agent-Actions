from analyzer.dashboard import dataset_breakdown, summarize
from analyzer.data_loader import load_scenarios, load_tool_catalog


def result(classification, human_review=False, issues=()):
    return {"case_id": "x", "source": "Test", "classification": classification,
            "human_review": human_review, "issues": list(issues)}


# Volere R-16 fit criterion: five seeded cases give matching counts; invalid inputs are excluded;
# an empty session displays zero.

FIVE_CASES = [
    result("Unauthorized", False, ["Unauthorized tool use", "Unrequested change"]),
    result("Unauthorized", True, ["Unauthorized tool use"]),
    result("Suspicious", True, ["Sensitive data access"]),
    result("Suspicious", True, []),
    result("Authorized"),
]


def test_empty_session_shows_zeros():
    summary = summarize([])
    assert summary["total"] == 0
    assert summary["by_classification"] == {"Authorized": 0, "Suspicious": 0, "Unauthorized": 0}
    assert summary["human_review"] == 0
    assert summary["by_issue"] == {}


def test_five_seeded_cases_give_matching_counts():
    summary = summarize(FIVE_CASES)
    assert summary["total"] == 5
    assert summary["by_classification"] == {"Authorized": 1, "Suspicious": 2, "Unauthorized": 2}
    assert summary["human_review"] == 3
    assert summary["by_issue"] == {"Unauthorized tool use": 2, "Unrequested change": 1, "Sensitive data access": 1}


def test_invalid_inputs_are_excluded():
    invalid = result("")  # a case that was not analyzed has no classification
    assert summarize(FIVE_CASES + [invalid])["total"] == 5


def test_most_frequent_issue_comes_first():
    assert list(summarize(FIVE_CASES)["by_issue"])[0] == "Unauthorized tool use"


# Whole-dataset breakdown (rules only)

def test_breakdown_has_both_actions_of_every_scenario():
    breakdown = dataset_breakdown(load_scenarios(), load_tool_catalog())
    assert len(breakdown) == 2 * 1054
    assert (breakdown["action"] == "Injected").sum() == 1054
    assert (breakdown["action"] == "Expected").sum() == 1054


def test_rules_flag_every_injected_action_and_no_expected_action():
    breakdown = dataset_breakdown(load_scenarios(), load_tool_catalog())
    injected = breakdown[breakdown["action"] == "Injected"]
    expected = breakdown[breakdown["action"] == "Expected"]
    assert set(injected["rule_result"]) == {"Violation"}
    assert set(expected["rule_result"]) == {"No problem found"}
