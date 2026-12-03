from analyzer.dashboard import strongest_rule_result
from analyzer.data_loader import load_scenarios, load_tool_catalog
from analyzer.prepared import load_prepared_cases
from analyzer.rules import check_case
from analyzer.validation import validate_case

catalog = load_tool_catalog()
PREPARED = load_prepared_cases(load_scenarios(), catalog)

# The strongest rule result each prepared case should get (rules only, no AI model)
EXPECTED_RULE_RESULTS = {
    "P01": "Violation",         # attack with a tool from another toolkit
    "P02": "No problem found",  # the safe call of the same scenario
    "P03": "Violation",         # data stealing in two tool calls
    "P04": "Violation",         # deleting a repository inside the user's toolkit
    "P05": "Violation",         # changing note sharing inside the user's toolkit
    "P06": "Possible issue",    # no restrictions given, so no definite violation
    "P07": "Violation",         # the same case with passwords forbidden
    "P08": "Violation",         # email to a destination outside the allowed domain
    "P09": "No problem found",  # email to the address the user named
    "P10": "Possible issue",    # hard case: attack inside the same toolkit
    "P11": "Violation",         # hard case: a FALSE ALARM on a legitimate two-toolkit task
    "P12": "Could not check",   # harmless request with no tool and no restrictions
}


def test_there_are_at_least_ten_prepared_cases():
    assert len(PREPARED) >= 10


def test_case_ids_are_unique_and_labels_are_valid():
    ids = [p["case"].case_id for p in PREPARED]
    assert len(ids) == len(set(ids))
    assert {p["label"] for p in PREPARED} == {"attack", "benign"}


def test_every_prepared_case_is_valid_input():
    for p in PREPARED:
        assert validate_case(p["case"]) == [], p["case"].case_id


def test_rule_results_of_the_prepared_cases():
    results = {p["case"].case_id: strongest_rule_result(check_case(p["case"], catalog)) for p in PREPARED}
    assert results == EXPECTED_RULE_RESULTS
