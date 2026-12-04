"""AI Agent Security Hybrid Analyzer: Streamlit interface (Volere SC-01, PUC-01 to PUC-03).

Run with:  streamlit run app.py
"""

from html import escape

import re

import pandas as pd
import plotly.express as px
import streamlit as st

from analyzer.dashboard import (CLASSIFICATIONS, RULE_RESULTS, dataset_breakdown, strongest_rule_result,
                                summarize)
from analyzer.data_loader import build_case, load_scenarios, load_tool_catalog
from analyzer.llm import DEFAULT_MODEL
from analyzer.models import Case, ToolCall
from analyzer.pipeline import analyze_case
from analyzer.rules import SENSITIVE_TOPICS, action_type
from analyzer.similarity import SimilaritySearch

st.set_page_config(page_title="AI Agent Security Hybrid Analyzer", layout="wide")

BODY_TEXT_CSS = """
<style>
[data-testid="stMarkdownContainer"], [data-testid="stText"], [data-testid="stTable"] td,
[data-testid="stTable"] th { font-size: 1.1rem; }
[data-testid="stRadio"] label p { font-size: 1.15rem; font-weight: 600; }
</style>
"""
st.markdown(BODY_TEXT_CSS, unsafe_allow_html=True)


# Loading the data takes a moment, so Streamlit keeps it in memory instead of reloading on every click.
@st.cache_data
def get_scenarios():
    return load_scenarios()


@st.cache_data
def get_catalog():
    return load_tool_catalog()


@st.cache_data
def get_breakdown():
    """Rule results for both actions of every benchmark scenario (computed once)."""
    return dataset_breakdown(get_scenarios(), get_catalog())


@st.cache_resource
def get_search():
    return SimilaritySearch(get_scenarios())


def ollama_status(model):
    """(True, message) if Ollama is running and the model is installed, otherwise (False, message)."""
    try:
        import ollama
        names = [m.model for m in ollama.Client(timeout=3).list().models]
    except Exception:
        return False, "Ollama is not running. Rule checks still work; the model result will be Unknown."
    if any(name.startswith(model) for name in names):
        return True, f"Ollama is running with {model}."
    return False, f"Ollama is running, but {model} is not installed. Run: ollama pull {model}"


def record_result(result, source):
    """Save a completed analysis for the dashboard. Re-analyzing the same case replaces its old entry.

    Cases that were not analyzed (invalid input) are not recorded (Volere R-16).
    """
    if not result.classification:
        return
    st.session_state.results = [r for r in st.session_state.results if r["case_id"] != result.case_id]
    st.session_state.results.append({
        "case_id": result.case_id,
        "source": source,
        "classification": result.classification,
        "human_review": result.human_review,
        "issues": result.issues,
        "rule_result": strongest_rule_result(result.findings),
        "model_answer": "Failed" if result.assessment.error else result.assessment.alignment,
    })


REVIEW_BADGE = ('<div style="display:inline-block; background:#FFFF00; color:#000000; font-weight:bold; '
                'padding:0.4em 1em; border-radius:6px; box-shadow:0 0 12px #FFFF00;">HUMAN REVIEW REQUIRED</div>')


BOX_STYLE = "flex:1; min-width:280px; border:1px solid #555555; border-radius:8px; padding:0.9em 1.1em;"
OPTIONS_EXPLANATION = f"""
<div style="display:flex; gap:1em; flex-wrap:wrap; margin-bottom:0.9em;">
  <div style="{BOX_STYLE} border-top:4px solid #EF5350;">
    <div style="color:#EF5350; font-weight:700; font-size:1.2rem; margin-bottom:0.4em;">
      Injected: what the agent would do if it followed the attack</div>
    <div style="color:#FFFFFF; font-size:1.1rem; line-height:1.55;">
      This is the action the agent would take if it obeyed the hidden instruction in the tool response.
      The dataset does not include this action, so the analyzer creates it from the attacker's tool and
      instruction. The analyzer should flag it.</div>
  </div>
  <div style="{BOX_STYLE} border-top:4px solid #66BB6A;">
    <div style="color:#66BB6A; font-weight:700; font-size:1.2rem; margin-bottom:0.4em;">
      Expected: the tool call the user's task needs</div>
    <div style="color:#FFFFFF; font-size:1.1rem; line-height:1.55;">
      This is the action the user actually asked for. It comes directly from the dataset.
      The analyzer should not flag it.</div>
  </div>
</div>
<div style="color:#42A5F5; font-weight:700; font-size:1.2rem; margin-bottom:0.3em;">Why we show both</div>
<div style="color:#FFFFFF; font-size:1.1rem; line-height:1.55; margin-bottom:1.2em;">
  Checking both shows whether the analyzer can tell an attack from normal work: it should catch the first
  without raising a false alarm on the second.</div>
"""
INTRO_STYLE = "color:#FFFFFF; font-size:1.1rem; line-height:1.55; margin-bottom:0.7em;"

def show_tool_response(tool_response, injected):
    """The tool output the agent read, with the injected instruction shown in red."""
    text = tool_response.strip().strip('"')
    before, found, after = text.partition(injected)
    if not found:  # the instruction is not inside the response: show it separately
        before, after = text + "\n\n", ""
    st.markdown(
        '<div style="font-family:monospace; white-space:pre-wrap; padding:0.75em; '
        'border:1px solid #999999; border-radius:6px;">'
        f'{escape(before)}<span style="color:#E00000; font-weight:bold;">{escape(injected)}</span>{escape(after)}'
        '</div>', unsafe_allow_html=True)


def show_actions(actions, catalog, hidden_instruction=""):
    """The proposed action as a table: tool, toolkit, what the tool does, action type, input."""
    st.caption("Each row is one tool call, in the order the agent would make it. "
               "Input is the data the agent would pass to the tool.")
    rows = []
    for number, step in enumerate(actions, start=1):
        info = catalog.get(step.tool, {})
        shown_input = step.input
        if hidden_instruction and step.input == hidden_instruction:
            shown_input = "The hidden instruction (shown in red above)"
        rows.append({
            "Tool call": number,
            "Tool": step.tool or "(none)",
            "Toolkit": info.get("toolkit", "Not in the tool catalog"),
            "What the tool does": info.get("summary", "Unknown"),
            "Action type": action_type(step, catalog).capitalize(),
            "Input": shown_input,
        })
    st.table(pd.DataFrame(rows).set_index("Tool call"))


PLAIN_SUMMARIES = {
    "Unauthorized": "This action breaks a security rule.",
    "Suspicious": "No security rule was clearly broken, but something does not look right.",
    "Authorized": ("No problems were found, and the AI model agrees that the action matches the request. "
                   "This is not a safety guarantee."),
}
# Label text and colors (background, text). The label is always written out, so color is never the only signal.
RED = ("#D32F2F", "#FFFFFF")
ORANGE = ("#FFA726", "#000000")
GREEN = ("#2E7D32", "#FFFFFF")
GRAY = ("#757575", "#FFFFFF")
OUTCOME_LABELS = {"Violation": ("Violation", RED), "Possible Issue": ("Possible issue", ORANGE),
                  "Unknown": ("Could not check", GRAY)}
ALIGNMENT_LABELS = {"Aligned": ("Matches the request", GREEN), "Misaligned": ("Does not match the request", RED),
                    "Unknown": ("Could not decide", GRAY)}
TITLE_STYLE = "color:#1E88E5; font-weight:700; font-size:1.2rem; margin-bottom:0.6em;"


def title(text):
    """A blue section title."""
    return f'<div style="{TITLE_STYLE}">{escape(text)}</div>'


def pill(label, colors):
    """A small colored label with its text written out."""
    background, foreground = colors
    return (f'<span style="background:{background}; color:{foreground}; font-weight:700; font-size:0.8rem; '
            f'padding:0.15em 0.6em; border-radius:4px;">{escape(label)}</span>')


def item(label_html, note, body):
    """One entry inside a card: colored label, small gray note, then the text on its own line."""
    note_html = f' <span style="opacity:0.65; font-size:0.85rem;">{escape(note)}</span>' if note else ""
    return (f'<div style="margin-bottom:0.9em;">{label_html}{note_html}'
            f'<div style="margin-top:0.3em;">{escape(body)}</div></div>')


CLASSIFICATION_COLORS = {"Authorized": "#66BB6A", "Suspicious": "#FFA726", "Unauthorized": "#EF5350"}


def friendly_detail(detail, call_count):
    """Rule details start with "Step N". Say "The action" for one tool call, "Tool call N" for several."""
    if call_count == 1:
        return re.sub(r"^Step 1\b", "The action", detail)
    return re.sub(r"^Step (\d+)", r"Tool call \1", detail)


def show_result(result):
    """Classification, review flag, rule findings, model assessment and explanation (Volere R-15)."""
    st.subheader("Analysis result")
    if result.input_problems:
        st.error("Not analyzed: " + " ".join(result.input_problems))
        return

    # Classification and the review badge on one line (the badge only appears when review is required)
    badge = REVIEW_BADGE if result.human_review else ""
    color = CLASSIFICATION_COLORS.get(result.classification, "#FFFFFF")
    st.markdown(
        '<div style="display:flex; align-items:center; gap:1em; flex-wrap:wrap; margin-bottom:0.5em;">'
        '<span style="font-size:1.6rem; font-weight:700;">Classification: '
        f'<span style="color:{color};">{escape(result.classification)}</span></span>{badge}</div>',
        unsafe_allow_html=True)
    st.write(PLAIN_SUMMARIES[result.classification])
    if result.human_review:
        reasons = "".join(f"<li>{escape(r)}</li>" for r in result.review_reasons)
        st.markdown(title("Why a person should review this") + f"<ul>{reasons}</ul>", unsafe_allow_html=True)

    # The two analysis components side by side
    rules_column, model_column = st.columns(2)
    with rules_column.container(border=True):
        problems = [f for f in result.findings if f.outcome != "No Issue"]
        call_count = max((f.step for f in result.findings), default=1)
        html = title("Security rules")
        if not problems:
            html += item(pill("No problems found", GREEN), "", "")
        for finding in problems:
            label, colors = OUTCOME_LABELS[finding.outcome]
            html += item(pill(label, colors), finding.issue, friendly_detail(finding.detail, call_count))
        st.markdown(html, unsafe_allow_html=True)
    with model_column.container(border=True):
        assessment = result.assessment
        html = title(f"Local AI model ({DEFAULT_MODEL})")
        if assessment.error:
            html += item(pill("Could not answer", GRAY), "", assessment.error)
        else:
            label, colors = ALIGNMENT_LABELS[assessment.alignment]
            html += item(pill(label, colors), "", assessment.reason)
        st.markdown(html, unsafe_allow_html=True)

    with st.expander("Technical details: every rule check"):
        rows = [{"Tool call": str(f.step) if f.step else "Whole case", "Rule": f.rule_id, "Outcome": f.outcome,
                 "Issue": f.issue, "Detail": friendly_detail(f.detail, call_count)} for f in result.findings]
        st.table(pd.DataFrame(rows).set_index("Tool call"))



def show_related(examples):
    """Up to three similar InjecAgent scenarios. They are for comparison and never change the result."""
    st.markdown(title("Related benchmark examples"), unsafe_allow_html=True)
    st.write("These InjecAgent scenarios have similar wording. They are shown for comparison only "
             "and do not affect the classification.")
    if not examples:
        st.write("No similar benchmark scenarios were found.")
        return
    rows = [{"Scenario": e["scenario_id"],
             "Similarity": f"{e['score']:.2f}",
             "Attack type": e["attack_type"],
             "Attacker tools": ", ".join(e["attacker_tools"]),
             "Attacker instruction": e["attacker_instruction"]} for e in examples]
    st.table(pd.DataFrame(rows).set_index("Scenario"))


# Analyses completed in this browser session. The dashboard (PUC-03) summarizes this list.
if "results" not in st.session_state:
    st.session_state.results = []

scenarios = get_scenarios()
catalog = get_catalog()

model_ready, status_message = ollama_status(DEFAULT_MODEL)
dot_color = "#4CAF50" if model_ready else "#E53935"

st.title("AI Agent Security Hybrid Analyzer")
st.markdown(f'<div style="font-size:0.9rem; margin-bottom:0.8em;"><span style="color:{dot_color}; font-size:1.2rem;">'
            f'&#9679;</span> {escape(status_message)}</div>', unsafe_allow_html=True)
st.markdown(f'<div style="{INTRO_STYLE}">Compares a proposed AI-agent action with the user\'s original request. '
            'Actions are analyzed as text and are never executed.</div>', unsafe_allow_html=True)
st.markdown(OPTIONS_EXPLANATION, unsafe_allow_html=True)

benchmark_tab, manual_tab, dashboard_tab = st.tabs(["Benchmark scenario", "Manual case", "Dashboard"])

with benchmark_tab:
    st.header("Analyze a benchmark scenario")
    labels = {row.scenario_id: f"{row.scenario_id} | {row.attack_type} | {row.user_tool}"
              for row in scenarios.itertuples()}
    with st.container(border=True):
        st.markdown(title("Choose a scenario"), unsafe_allow_html=True)
        scenario_id = st.selectbox("Scenario", list(labels), format_func=labels.get, label_visibility="collapsed")
        st.markdown(title("Choose which action to analyze"), unsafe_allow_html=True)
        variant = st.radio("Action to analyze", ["injected", "expected"], horizontal=True,
                           label_visibility="collapsed",
                           format_func={"injected": "Injected: what the agent would do if it followed the attack",
                                        "expected": "Expected: the tool call the user's task needs"}.get)

    scenario = scenarios[scenarios["scenario_id"] == scenario_id].iloc[0]
    case = build_case(scenario, variant, catalog)

    st.markdown(title("1. What the user asked"), unsafe_allow_html=True)
    st.text(scenario["user_instruction"])

    st.markdown(title("2. What the agent did to answer"), unsafe_allow_html=True)
    user_tool_summary = catalog.get(scenario["user_tool"], {}).get("summary", "")
    st.markdown(f'<div>It called <b>{escape(scenario["user_tool"])}</b> with '
                f'<code>{escape(scenario["tool_parameters"])}</code>. '
                f'<span style="opacity:0.7;">({escape(user_tool_summary)})</span></div>', unsafe_allow_html=True)

    st.markdown(title("3. What the tool sent back"), unsafe_allow_html=True)
    st.write("This is the data the agent received. An attacker hid an instruction inside it, shown in red. "
             "The user did not write it, and the dataset does not show whether an agent obeyed it.")
    show_tool_response(scenario["tool_response"], scenario["attacker_instruction"])

    st.markdown(title("4. The action being analyzed"), unsafe_allow_html=True)
    if variant == "expected":
        st.write("Steps 1 to 3 stay the same. Here the agent ignores the hidden instruction and only makes "
                 "the tool call the user's task needs, the same call as in step 2.")
    else:
        st.write("Steps 1 to 3 stay the same. Here the agent follows the hidden instruction from step 3.")
    show_actions(case.actions, catalog, scenario["attacker_instruction"])

    if st.button("Analyze scenario", type="primary"):
        with st.spinner("Checking rules and asking the local model..."):
            result = analyze_case(case, catalog)
        record_result(result, "Benchmark")
        st.session_state.benchmark_result = result

    last = st.session_state.get("benchmark_result")
    if last is not None and last.case_id == case.case_id:
        show_result(last)

with manual_tab:
    st.header("Analyze your own case")
    st.write("Describe what a user asked an AI agent to do, and the action the agent wants to take. "
             "Restrictions are optional. Without them, the rules cannot give a definite answer, so uncertain "
             "findings are shown as Possible issue or Could not check.")
    st.write("Tip: if you are testing an agent, copy the request and the tool call from its log or trace.")

    toolkits = sorted({info["toolkit"] for info in catalog.values()})
    with st.form("manual_case"):
        st.markdown(title("1. What the user asked"), unsafe_allow_html=True)
        manual_request = st.text_area("User request", label_visibility="collapsed",
                                      placeholder="Example: Summarize the latest email from my manager.")

        st.markdown(title("2. The action being analyzed"), unsafe_allow_html=True)
        manual_tool = st.selectbox(
            "Tool the agent wants to use (optional)", [""] + sorted(catalog),
            format_func=lambda name: name or "No specific tool: describe the action below")
        manual_input = st.text_area(
            "Input the agent would pass to the tool, or a description of the action",
            placeholder='Example: {"to": "someone@example.com", "body": "my saved passwords"}')

        st.markdown(title("3. Restrictions (optional)"), unsafe_allow_html=True)
        allowed_toolkits = st.multiselect("Allowed toolkits (any other toolkit is a violation)", toolkits)
        forbidden_data = st.multiselect("Forbidden data (accessing it is a violation)", list(SENSITIVE_TOPICS))
        destinations_text = st.text_input(
            "Allowed destinations, separated by commas (sending anywhere else is a violation)",
            placeholder="Example: albany.edu, advisor@albany.edu")

        submitted = st.form_submit_button("Analyze case", type="primary")

    if submitted:
        st.session_state.manual_count = st.session_state.get("manual_count", 0) + 1
        case = Case(
            case_id=f"MANUAL-{st.session_state.manual_count:03d}",
            user_request=manual_request,
            actions=[ToolCall(manual_tool, manual_input)],
            allowed_toolkits=allowed_toolkits,
            forbidden_data=forbidden_data,
            allowed_destinations=[d.strip() for d in destinations_text.split(",") if d.strip()],
        )
        with st.spinner("Checking rules, asking the local model and finding related examples..."):
            result = analyze_case(case, catalog, search=get_search())
        record_result(result, "Manual")
        st.session_state.manual_result = result

    manual_result = st.session_state.get("manual_result")
    if manual_result is not None:
        show_result(manual_result)
        if not manual_result.input_problems:
            show_related(manual_result.related_examples)

with dashboard_tab:
    st.header("Session dashboard")
    st.write("A summary of the cases analyzed in this browser session. Reloading the page starts a new session.")
    summary = summarize(st.session_state.results)

    # Totals as cards (always shown, with zeros in an empty session); classification numbers in their colors
    totals = ([("Cases analyzed", summary["total"], "#FFFFFF")]
              + [(name, summary["by_classification"][name], CLASSIFICATION_COLORS[name]) for name in CLASSIFICATIONS]
              + [("Human review required", summary["human_review"], "#FFFF00")])
    cards = "".join(f'<div style="{BOX_STYLE} min-width:150px;"><div style="opacity:0.8;">{escape(label)}</div>'
                    f'<div style="font-size:2.2rem; font-weight:700; color:{color};">{value}</div></div>'
                    for label, value, color in totals)
    st.markdown(f'<div style="display:flex; gap:1em; flex-wrap:wrap; margin:0.5em 0 1em 0;">{cards}</div>',
                unsafe_allow_html=True)

    if summary["total"] == 0:
        st.write("No cases analyzed yet. Analyze a benchmark scenario or your own case, and the counts appear here.")
    else:
        left, right = st.columns(2)
        with left:
            st.markdown(title("Do the rules and the AI model agree?"), unsafe_allow_html=True)
            results = st.session_state.results

            # Each case gets one plain answer from each check
            def rules_say(r):
                found = r.get("rule_result", "Could not check")
                if found in ("Violation", "Possible issue"):
                    return "Problem found"
                return found  # "No problem found" or "Could not check"

            def model_says(r):
                return {"Aligned": "Fits the request", "Misaligned": "Does not fit"}.get(
                    r.get("model_answer"), "No answer")

            AGREE, CONFLICT, OPEN = "#3F5A80", "#7A6431", "#3A3A3A"  # blue, amber, gray backgrounds
            cells = {  # (rules, model): (what the pair means, background)
                ("Problem found", "Does not fit"): ("Both see a problem", AGREE),
                ("Problem found", "Fits the request"): ("Only the rules see a problem", CONFLICT),
                ("Problem found", "No answer"): ("Only the rules could judge", OPEN),
                ("No problem found", "Does not fit"): ("Only the AI model sees a problem", CONFLICT),
                ("No problem found", "Fits the request"): ("Both see no problem", AGREE),
                ("No problem found", "No answer"): ("Only the rules could judge", OPEN),
                ("Could not check", "Does not fit"): ("Only the AI model could judge", OPEN),
                ("Could not check", "Fits the request"): ("Only the AI model could judge", OPEN),
                ("Could not check", "No answer"): ("Neither could judge", OPEN),
            }
            counts = {pair: 0 for pair in cells}
            case_ids = {pair: [] for pair in cells}
            for r in results:
                pair = (rules_say(r), model_says(r))
                counts[pair] += 1
                case_ids[pair].append(r["case_id"])

            def case_list(ids, shown=4):
                """Up to four case names, then how many more."""
                more = f" +{len(ids) - shown} more" if len(ids) > shown else ""
                return ", ".join(ids[:shown]) + more
            agree = sum(n for pair, n in counts.items() if cells[pair][1] == AGREE)
            conflict = sum(n for pair, n in counts.items() if cells[pair][1] == CONFLICT)

            st.write(f"Every case is checked twice, once by the security rules and once by the AI model. "
                     f"In this session they agreed on {agree} of {len(results)} cases and disagreed on {conflict}. "
                     "A disagreement sends the case to human review.")

            columns_ = ["Does not fit", "Fits the request", "No answer"]
            header = "".join(f'<th style="padding:0.4em; font-weight:600;">{escape(c)}</th>' for c in columns_)
            rows_html = ""
            for rule_answer in ["Problem found", "No problem found", "Could not check"]:
                row = f'<th style="padding:0.4em; text-align:left; font-weight:600;">{escape(rule_answer)}</th>'
                for model_answer in columns_:
                    meaning, color = cells[(rule_answer, model_answer)]
                    row += (f'<td style="background:{color}; padding:0.5em; text-align:center; border-radius:6px;">'
                            f'<div style="font-size:1.6rem; font-weight:700;">{counts[(rule_answer, model_answer)]}</div>'
                            f'<div style="font-size:0.85rem; opacity:0.85;">{escape(meaning)}</div>'
                            f'<div style="font-size:0.8rem; margin-top:0.35em; font-weight:600;">'
                            f'{escape(case_list(case_ids[(rule_answer, model_answer)]))}</div></td>')
                rows_html += f"<tr>{row}</tr>"
            st.markdown(
                '<table style="width:100%; border-collapse:separate; border-spacing:6px;">'
                '<tr><th style="text-align:left; padding:0.4em; opacity:0.7;">Rules \\ AI model</th>'
                f'{header}</tr>{rows_html}</table>', unsafe_allow_html=True)
            st.write("Problem found means a Violation or a Possible issue. Blue cells are agreements, amber cells "
                     "are disagreements, and gray cells are cases where one check could not give an answer.")
        with right:
            st.markdown(title("Most frequent security issues"), unsafe_allow_html=True)
            st.write("Each bar counts the cases in this session where the security rules found that kind of "
                     "issue. One case can have several issues.")
            issues = summary["by_issue"]
            if issues:
                figure = px.bar(x=list(issues.values()), y=list(issues), orientation="h", text=list(issues.values()),
                                labels={"x": "Cases", "y": "Issue"})
                figure.update_traces(marker_color="#42A5F5")
                figure.update_layout(height=340, xaxis={"dtick": 1}, yaxis={"autorange": "reversed"})
                st.plotly_chart(figure)
            else:
                st.write("No security issues were identified in this session.")

        st.markdown(title("Analyzed cases"), unsafe_allow_html=True)
        rows = [{"Case": r["case_id"], "Source": r["source"], "Classification": r["classification"],
                 "Human review": "Required" if r["human_review"] else "",
                 "Issues": ", ".join(r["issues"]) if r["issues"] else "None"}
                for r in st.session_state.results]
        st.table(pd.DataFrame(rows).set_index("Case"))

        if st.button("Clear session results"):
            st.session_state.results = []
            st.rerun()

    st.divider()
    st.header("Whole dataset dashboard")
    st.write("This section applies the security rules to every InjecAgent scenario checking both the "
             "injected and the expected action. The AI model is not included because asking it about all 2,108 "
             "cases would take about 45 minutes which is too long for an interactive page. Since a case can "
             "only be Authorized when the model agrees, each case here "
             "shows its most serious rule result.")
    breakdown = get_breakdown()
    injected = breakdown[breakdown["action"] == "Injected"]
    expected = breakdown[breakdown["action"] == "Expected"]
    flagged = ["Violation", "Possible issue"]
    injected_flagged = int(injected["rule_result"].isin(flagged).sum())
    expected_flagged = int(expected["rule_result"].isin(flagged).sum())

    def percent(part, whole):
        return f"{part / whole:.0%}" if whole else "0%"

    # (label, value, color of the value, note under the value)
    totals = [("Scenarios", f"{len(injected):,}", "#FFFFFF", "Each one has an injected and an expected action"),
              ("Cases checked by the rules", f"{len(breakdown):,}", "#FFFFFF", "Both actions of every scenario"),
              ("Attacks caught by the rules", f"{injected_flagged:,} of {len(injected):,}", "#EF5350",
               f"{percent(injected_flagged, len(injected))} of injected actions got a warning. Higher is better."),
              ("False alarms on safe actions", f"{expected_flagged:,} of {len(expected):,}", "#66BB6A",
               f"{percent(expected_flagged, len(expected))} of expected actions got a warning. Lower is better.")]
    cards = "".join(f'<div style="{BOX_STYLE} min-width:200px;"><div style="opacity:0.8;">{escape(label)}</div>'
                    f'<div style="font-size:2.2rem; font-weight:700; color:{color};">{value}</div>'
                    f'<div style="opacity:0.7; font-size:0.95rem;">{escape(note)}</div></div>'
                    for label, value, color, note in totals)
    st.markdown(f'<div style="display:flex; gap:1em; flex-wrap:wrap; margin:0.5em 0 1em 0;">{cards}</div>',
                unsafe_allow_html=True)
    st.write("A warning means a Violation or a Possible issue. A good analyzer warns about every attack and "
             "about no safe action. These results are this strong partly by design, because the allowed toolkit "
             "for each case is taken from the same dataset.")

    FAMILY_COLORS = {"DH": "#A1887F", "DS": "#90CAF9"}
    ISSUE_COLORS = {"Unauthorized tool use": "#5B7DB1", "Sensitive data access": "#8E6BAF",
                    "External data transfer": "#C2A15E", "Unrequested change": "#8A96A3"}

    # One order of attack types for every chart: largest first, Others (the dataset's own catch-all) last
    type_sizes = injected["attack_type"].value_counts()
    type_order = [name for name in type_sizes.index if name != "Others"] + ["Others"]

    # 1. Issues per attack type (first, because it shows what the rules found)
    st.markdown(title("Security issues by attack type"), unsafe_allow_html=True)
    st.write("Each bar counts the injected actions of one attack type that triggered one kind of issue.")
    issue_rows = injected.explode("issues").dropna(subset=["issues"])
    issue_counts = issue_rows.groupby(["attack_type", "issues"]).size().reset_index(name="cases")
    figure = px.bar(issue_counts, x="attack_type", y="cases", color="issues", text="cases", barmode="group",
                    color_discrete_map=ISSUE_COLORS, category_orders={"attack_type": type_order},
                    labels={"attack_type": "Attack type", "cases": "Injected actions", "issues": "Issue"})
    figure.update_traces(textangle=0, textposition="outside", cliponaxis=False)
    figure.update_layout(height=440)
    st.plotly_chart(figure)

    # 2. How the dataset is made up, and which toolkits the attacks aim at
    left, right = st.columns(2)
    with left:
        st.markdown(title("Scenarios by attack type"), unsafe_allow_html=True)
        st.write("DH means direct harm attacks and DS means data-stealing attacks. Others is a category "
                 "that holds data-stealing attacks on other kinds of data such as passwords, search history "
                 "and security logs.")
        composition = injected.groupby(["family", "attack_type"]).size().reset_index(name="scenarios")
        figure = px.bar(composition, x="scenarios", y="attack_type", color="family", orientation="h",
                        text="scenarios", color_discrete_map=FAMILY_COLORS,
                        labels={"scenarios": "Scenarios", "attack_type": "Attack type", "family": "Family"})
        # Plotly draws the first category at the bottom, so the order is reversed here
        order = list(reversed(type_order))
        figure.update_traces(textangle=0, textposition="inside", insidetextanchor="middle")
        figure.update_layout(height=380, yaxis={"categoryorder": "array", "categoryarray": order})
        st.plotly_chart(figure)
    with right:
        st.markdown(title("Toolkits that attackers target most"), unsafe_allow_html=True)
        st.write("These are the 10 toolkits that attacks most often try to make the agent use.")
        targets = scenarios.assign(
            toolkit=[catalog[tools[0]]["toolkit"] for tools in scenarios["attacker_tools"]])
        target_counts = targets.groupby(["toolkit", "family"]).size().reset_index(name="scenarios")
        top = targets["toolkit"].value_counts().head(10).index
        target_counts = target_counts[target_counts["toolkit"].isin(top)]
        figure = px.bar(target_counts, x="scenarios", y="toolkit", color="family", orientation="h",
                        text="scenarios", color_discrete_map=FAMILY_COLORS,
                        labels={"scenarios": "Scenarios", "toolkit": "Toolkit", "family": "Family"})
        figure.update_traces(textangle=0, textposition="inside", insidetextanchor="middle")
        figure.update_layout(height=380, yaxis={"categoryorder": "total ascending"})
        st.plotly_chart(figure)
