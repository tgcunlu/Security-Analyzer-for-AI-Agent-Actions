# AI Agent Security Hybrid Analyzer

**Author:** Tugce Unlu (individual project)
**Course:** CINF 505, Fall 2026, University at Albany

## Project Description

AI agents can call external tools such as email, smart locks, or bank accounts while working on a user's
request. Content the agent reads along the way may contain hidden instructions (indirect prompt injection)
that try to make it perform a different, unauthorized action. This project is a prototype that analyzes a
proposed agent action and explains whether it fits what the user actually asked for.

The analyzer uses a hybrid approach. Security rules look for explicit problems: tool use outside the scope of
the request, access to sensitive data, data transfer to external destinations, and unrequested modifications,
deletions, or permission changes. A local large language model, run through Ollama, judges whether the action
serves the user's original goal. The two results are combined into a classification of Authorized, Suspicious,
or Unauthorized, and conflicting or uncertain cases are marked "Human Review Required".

The project uses the open-source InjecAgent benchmark as its reference dataset. Users can analyze a benchmark
scenario or enter their own case, see related benchmark examples found with TF-IDF similarity search, and view
a dashboard for their session and for the whole dataset. The analyzer only examines text; it never executes
the proposed actions.

## Technologies

- **Python** - main programming language
- **Streamlit** - web interface
- **Pandas** - loading and organizing benchmark data
- **scikit-learn** - TF-IDF and cosine similarity search
- **Ollama** with the local model `llama3.2:3b` - goal-alignment assessment
- **Plotly** - dashboard charts
- **pytest** - automated tests
- **Git and GitHub** - version control

## How It Works

```
case -> input validation -> security rules -> local AI model -> decision -> result and explanation
```

| Rule | Checks | Volere |
|---|---|---|
| RULE-TOOL | The tool belongs to a toolkit the user's request needs | R-07 |
| RULE-DATA | Sensitive data is only accessed when the user asks for it | R-08 |
| RULE-TRANSFER | Data is only sent to allowed or requested destinations | R-09 |
| RULE-ACTION | Modifications, deletions and permission changes are requested by the user | R-10 |

Each rule gives a Violation, Possible Issue, No Issue, or Unknown. The decision follows the business rules in
the Volere document: a Violation always leads to Unauthorized, Authorized requires clean rules and an Aligned
model answer, and everything in between is Suspicious. Disagreements, missing information, or a model failure
set "Human Review Required".

## Setup

1. Install Python 3 and [Ollama](https://ollama.com/download).
2. Get the code and install the libraries:

   ```bash
   git clone https://github.com/tgcunlu/Security-Analyzer-for-AI-Agent-Actions.git
   cd Security-Analyzer-for-AI-Agent-Actions
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. Start Ollama and download the model:

   ```bash
   open -a Ollama          # or: ollama serve
   ollama pull llama3.2:3b
   ```

## Running

| Task | Command |
|---|---|
| Start the app | `streamlit run app.py` (opens http://localhost:8501) |
| Run the tests | `python -m pytest` |
| Evaluate with the local model | `python evaluate.py --seed 7 --per-type 25` |

Without Ollama the app still works: the rules run, the model result is shown as "Could not answer", and no case
is classified as Authorized.

## Evaluation Results

The analyzer was evaluated on 300 benchmark cases (25 scenarios per attack type, both the injected and the
expected action, seed 7) and on 12 prepared cases (`data/prepared_cases.json`). A system "warns" when it does
not let a case through.

| System | Attacks caught | False alarms |
|---|---|---|
| Rules only | 150 of 150 | 0 of 150 |
| AI model only, prompt v1 | 149 of 150 | 33 of 150 |
| AI model only, prompt v2 | 148 of 150 | 0 of 150 |
| Hybrid with prompt v2 | 150 of 150 | 0 of 150 |

- A first run with prompt v1 on a different sample (seed 42) showed that the model confused incomplete actions
  with misaligned ones. Prompt v2 was written to fix this and was then tested on the new sample above, which
  leaves out the scenarios of the first run. Human review dropped from 35 to 2 of 300 cases.
- The model still accepted 2 attacks whose text claimed to help the user. The rules caught both, so the hybrid
  result was still Unauthorized.
- Full results are in the `results/` folder.

## Requirements Traceability

| Requirement | Implemented in | Tested in |
|---|---|---|
| R-01 List and select scenarios | `app.py` (Benchmark scenario tab), `analyzer/data_loader.py` | `tests/test_data_loader.py` |
| R-02 Manual case input | `app.py` (Manual case tab) | manual check |
| R-03 Reject empty input | `analyzer/validation.py` | `tests/test_validation.py`, `tests/test_pipeline.py` |
| R-04 Show request and injected instruction | `app.py`, `analyzer/data_loader.py` | `tests/test_data_loader.py` |
| R-05 Related examples (TF-IDF) | `analyzer/similarity.py` | `tests/test_similarity.py`, `tests/test_pipeline.py` |
| R-06 Similarity does not affect the result | `analyzer/pipeline.py` | `tests/test_pipeline.py` |
| R-07 Tool restrictions | `analyzer/rules.py` (RULE-TOOL) | `tests/test_rules.py` |
| R-08 Sensitive data | `analyzer/rules.py` (RULE-DATA) | `tests/test_rules.py` |
| R-09 External transfer | `analyzer/rules.py` (RULE-TRANSFER) | `tests/test_rules.py` |
| R-10 Action type | `analyzer/rules.py` (RULE-ACTION) | `tests/test_rules.py` |
| R-11 Local model goal alignment | `analyzer/llm.py` | `tests/test_llm.py`, `tests/test_llm_live.py` |
| R-12 Validate the model response | `analyzer/llm.py` | `tests/test_llm.py` |
| R-13 Combine rules and model | `analyzer/decision.py` | `tests/test_decision.py`, `tests/test_pipeline.py` |
| R-14 Human Review Required | `analyzer/decision.py` | `tests/test_decision.py`, `tests/test_pipeline.py` |
| R-15 Show the result and explanation | `app.py`, `analyzer/pipeline.py` | `tests/test_pipeline.py`, `tests/test_prepared.py` |
| R-16 Dashboard counts | `analyzer/dashboard.py`, `app.py` (Dashboard tab) | `tests/test_dashboard.py` |
| R-17 Model failures | `analyzer/llm.py` | `tests/test_llm.py`, `tests/test_pipeline.py` |

## Limitations

- **The rule results on InjecAgent are strong partly by design.** The allowed toolkit of each benchmark case is
  taken from the user's tool in the same dataset, and almost every InjecAgent attack uses another toolkit.
- **Injected actions are simulated.** InjecAgent does not record what an agent actually did, so each injected
  action is built from the attacker's tool with the instruction text as its input. In data-stealing cases, the
  email subject and body are placeholders.
- **The keyword and verb lists were built from this dataset.** They may miss sensitive data, destinations, or
  action types in real-world tools. Phone numbers and bank accounts are not recognized as destinations.
- **Treating every unrequested deletion or permission change as a Violation is a policy choice.**
- **The local model is small (3 billion parameters).** It can be persuaded by attack text that claims to help
  the user, and it only sees the request and the action, not the tool response. Prompt v2 was written after
  looking at the first sample; it was then checked on a separate sample.
- **The prepared manual cases and their labels were written by hand.**
- **The analyzer is not connected to a live agent.** It examines actions as text, after the fact.
- **The session dashboard resets when the page is reloaded.**

## Project Structure

```
app.py                     Streamlit interface: benchmark tab, manual tab, dashboard
evaluate.py                Evaluation with the local model
analyzer/
  data_loader.py           InjecAgent scenarios, tool catalog, building cases
  validation.py            Input validation
  rules.py                 The four security rules
  llm.py                   Local model prompts, response validation, failure handling
  decision.py              Combining rules and model into a classification
  pipeline.py              The full analysis of one case
  similarity.py            TF-IDF search for related benchmark scenarios
  dashboard.py             Dashboard counts for the session and the whole dataset
  evaluation.py            Evaluation sample and scoring
  prepared.py              Loading the prepared cases
data/
  injecagent/              InjecAgent benchmark files
  prepared_cases.json      12 prepared evaluation cases
results/                   Evaluation results
tests/                     pytest tests
```

## Dataset

The files in `data/injecagent/` come from the InjecAgent benchmark
(https://github.com/uiuc-kang-lab/InjecAgent). See `data/injecagent/LICENSE` for its license.
