"""Counts for the session dashboard (Volere PUC-03, R-16)."""

from collections import Counter

from analyzer.decision import AUTHORIZED, SUSPICIOUS, UNAUTHORIZED

CLASSIFICATIONS = (AUTHORIZED, SUSPICIOUS, UNAUTHORIZED)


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
