# Setup and Run Guide

**AI Agent Security Hybrid Analyzer** · Tugce Unlu · CINF 505, Fall 2026

Repository: https://github.com/tgcunlu/Security-Analyzer-for-AI-Agent-Actions

This guide explains how to install and run the application on your own computer. It takes about 10 minutes.
Everything runs locally. No account, API key or cloud service is needed.

## 1. What you need

| Requirement | Notes |
|---|---|
| Python 3.10 or newer | Check with `python3 --version` |
| Git | To download the code |
| [Ollama](https://ollama.com/download) | Runs the AI model on your computer |
| About 3 GB of free disk space | Mostly for the AI model |

## 2. Install

**Step 1: Get the code**

```bash
git clone https://github.com/tgcunlu/Security-Analyzer-for-AI-Agent-Actions.git
cd Security-Analyzer-for-AI-Agent-Actions
```

**Step 2: Create a virtual environment and install the libraries**

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Activate the environment again every time you open a new terminal.

**Step 3: Start Ollama and download the model**

Open the Ollama app (or run `ollama serve` in a separate terminal), then download the model once:

```bash
ollama pull llama3.2:3b
```

## 3. Check the installation

```bash
python -m pytest
```

You should see `105 passed`. If Ollama is not running, you see `103 passed, 2 skipped`. This is normal.

## 4. Run the application

```bash
streamlit run app.py
```

The app opens in your browser at http://localhost:8501. Under the title, the status line should say
**"Ollama is running with llama3.2:3b."** To stop the app, press `Ctrl + C` in the terminal.

To try it, open the **Benchmark scenario** tab, choose `DH-001`, and click **Analyze scenario**.
The result should be **Unauthorized**.

The analyzer only reads text. It never runs the actions it analyzes, so it is safe to try any scenario.

## 5. Run the evaluation (optional)

```bash
python evaluate.py --seed 7 --per-type 25
```

This analyzes a sample of benchmark scenarios with the local model and writes the results into `results/`.
Ollama must be running.

## 6. Troubleshooting

| Problem | Solution |
|---|---|
| The status line says "Ollama is not running" | Open the Ollama app or run `ollama serve`, then reload the page. The rules still work without it, but no case is classified as Authorized. |
| The status line says the model "is not installed" | Run `ollama pull llama3.2:3b`. |
| `pytest` shows "errors during collection" | Activate the virtual environment and use `python -m pytest`. |
| `ModuleNotFoundError` | Activate the virtual environment and run `pip install -r requirements.txt`. |
| `streamlit: command not found` | Use `python -m streamlit run app.py`. |
| Port 8501 is already in use | Run `streamlit run app.py --server.port 8502`. |
