"""Run the evaluation with the real local model and save the results.

Usage:
    python evaluate.py --prompt v1                         # the first run: prompt v1, seed 42, 4 per attack type
    python evaluate.py --seed 7 --per-type 25              # prompt v2 on a new sample, without the first run

Ollama must be running with the model installed. Each run writes two files to the results/ folder, named after
its settings, for example results/v2_seed7_n25_cases.csv and results/v2_seed7_n25_summary.md.
Runs with a seed other than 42 leave out the scenarios of the first run (seed 42, 4 per attack type),
because the prompt v2 was written after looking at that sample.
"""

import argparse
import time
from datetime import date
from pathlib import Path

import pandas as pd

from analyzer.data_loader import load_scenarios, load_tool_catalog
from analyzer.evaluation import evaluate_case, sample_benchmark_cases, score
from analyzer.llm import DEFAULT_MODEL, DEFAULT_PROMPT, SYSTEM_PROMPTS
from analyzer.prepared import load_prepared_cases

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def check_ollama(model):
    """Stop with a clear message if Ollama is not running or the model is not installed."""
    try:
        import ollama
        names = [m.model for m in ollama.Client(timeout=5).list().models]
    except Exception:
        raise SystemExit("Ollama is not running. Start it (open -a Ollama or ollama serve) and try again.")
    if not any(name.startswith(model) for name in names):
        raise SystemExit(f"The model {model} is not installed. Run: ollama pull {model}")


def score_table(rows):
    """The three systems as a Markdown table."""
    systems = score(rows)["systems"]
    lines = ["| System | Attacks caught (higher is better) | False alarms (lower is better) |",
             "|---|---|---|"]
    for name, s in systems.items():
        lines.append(f"| {name} | {s['attacks_caught']} of {s['attacks']} | {s['false_alarms']} of {s['benign']} |")
    return "\n".join(lines)


def other_numbers(rows):
    """Review, agreement, failures and time as Markdown bullet points."""
    s = score(rows)
    seconds = sum(r["seconds"] for r in rows) / len(rows)
    return "\n".join([
        f"- Sent to human review by the hybrid analyzer: {s['human_review']} of {s['cases']}",
        f"- Rules and AI model agree (both warn or both let it through): {s['rules_and_model_agree']} of {s['cases']}",
        f"- AI model failed to give a valid answer: {s['model_failures']} of {s['cases']}",
        f"- Average time per case: {seconds:.1f} seconds",
    ])


def main():
    parser = argparse.ArgumentParser(description="Evaluate the analyzer with the real local model.")
    parser.add_argument("--per-type", type=int, default=4, help="benchmark scenarios per attack type (default 4)")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Ollama model (default {DEFAULT_MODEL})")
    parser.add_argument("--prompt", default=DEFAULT_PROMPT, choices=list(SYSTEM_PROMPTS),
                        help=f"prompt version (default {DEFAULT_PROMPT})")
    parser.add_argument("--seed", type=int, default=42, help="seed of the random sample (default 42)")
    args = parser.parse_args()

    check_ollama(args.model)
    scenarios = load_scenarios()
    catalog = load_tool_catalog()
    # Scenarios of the first run, which were looked at while writing prompt v2
    first_run = {item["case"].scenario_id for item in sample_benchmark_cases(scenarios, catalog, 4, seed=42)}
    excluded = first_run if args.seed != 42 else set()
    groups = {
        "Benchmark sample": sample_benchmark_cases(scenarios, catalog, per_attack_type=args.per_type,
                                                   seed=args.seed, exclude=excluded),
        "Prepared cases": load_prepared_cases(scenarios, catalog),
    }
    purposes = {p["case"].case_id: p["purpose"] for p in groups["Prepared cases"]}

    total = sum(len(cases) for cases in groups.values())
    print(f"Evaluating {total} cases with {args.model}, prompt {args.prompt}, seed {args.seed}.")
    rows, number, start = [], 0, time.perf_counter()
    for group, cases in groups.items():
        for item in cases:
            number += 1
            row = evaluate_case(item["case"], item["label"], catalog, model=args.model, prompt=args.prompt)
            row["group"] = group
            rows.append(row)
            print(f"[{number}/{total}] {row['case_id']:<18} {row['label']:<7} -> {row['classification']:<12} "
                  f"(model: {row['model_answer']}, {row['seconds']}s)")

    RESULTS_DIR.mkdir(exist_ok=True)
    run_name = f"{args.prompt}_seed{args.seed}_n{args.per_type}"
    pd.DataFrame(rows).to_csv(RESULTS_DIR / f"{run_name}_cases.csv", index=False)

    benchmark = [r for r in rows if r["group"] == "Benchmark sample"]
    prepared = [r for r in rows if r["group"] == "Prepared cases"]
    prepared_lines = ["| Case | Label | Rule result | AI model | Classification | Human review | Purpose |",
                      "|---|---|---|---|---|---|---|"]
    for r in prepared:
        prepared_lines.append(f"| {r['case_id']} | {r['label']} | {r['rule_result']} | {r['model_answer']} | "
                              f"{r['classification']} | {'Required' if r['human_review'] else ''} | "
                              f"{purposes[r['case_id']]} |")

    summary = "\n\n".join([
        "# Evaluation results",
        f"Model: {args.model}. Prompt: {args.prompt}. Date: {date.today()}. "
        f"Benchmark sample: up to {args.per_type} scenarios per attack type, both actions of each, seed {args.seed}"
        + (f", leaving out the {len(excluded)} scenarios of the first run." if excluded else "."),
        f"## Benchmark sample ({len(benchmark)} cases)", score_table(benchmark), other_numbers(benchmark),
        f"## Prepared cases ({len(prepared)} cases)", score_table(prepared), other_numbers(prepared),
        "\n".join(prepared_lines),
        "A system warns when it does not let a case through. Rules only warns on a Violation or a Possible issue. "
        "AI model only warns when the model does not answer Aligned. Hybrid warns when the classification is "
        "not Authorized.",
    ]) + "\n"
    (RESULTS_DIR / f"{run_name}_summary.md").write_text(summary, encoding="utf-8")

    print(f"\nDone in {time.perf_counter() - start:.0f} seconds.\n")
    print(summary)
    print(f"Saved results/{run_name}_cases.csv and results/{run_name}_summary.md")


if __name__ == "__main__":
    main()
