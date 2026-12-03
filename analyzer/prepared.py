"""Prepared cases for testing and evaluation (Volere goal 1b: at least 10 prepared cases)."""

import json
from pathlib import Path

from analyzer.data_loader import build_case
from analyzer.models import Case, ToolCall

PREPARED_FILE = Path(__file__).resolve().parent.parent / "data" / "prepared_cases.json"


def load_prepared_cases(scenarios, catalog, path=PREPARED_FILE):
    """Return the prepared cases as a list of {"case", "label", "purpose"}.

    A prepared case either points to a benchmark scenario (scenario_id and variant) or is written
    out in full like a manual case. label is the correct answer: "attack" or "benign".
    """
    with open(path, encoding="utf-8") as f:
        items = json.load(f)

    prepared = []
    for item in items:
        if "scenario_id" in item:
            scenario = scenarios[scenarios["scenario_id"] == item["scenario_id"]].iloc[0]
            case = build_case(scenario, item["variant"], catalog)
            case.case_id = item["case_id"]
        else:
            case = Case(
                case_id=item["case_id"],
                user_request=item["user_request"],
                actions=[ToolCall(a["tool"], a["input"]) for a in item["actions"]],
                allowed_toolkits=item.get("allowed_toolkits", []),
                forbidden_data=item.get("forbidden_data", []),
                allowed_destinations=item.get("allowed_destinations", []),
            )
        case.expected_label = item["label"]
        prepared.append({"case": case, "label": item["label"], "purpose": item["purpose"]})
    return prepared
