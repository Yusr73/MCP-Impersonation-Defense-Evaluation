# MCP tool-identity ambiguity lab (Section 6 recreation)

    python -m venv venv && . venv/bin/activate
    pip install "mcp==1.25.0"
    python run_experiments.py

- `servers/psp_server.py` – one stdio MCP server; `--role legit|attacker`, `--description` controls metadata
- `run_experiments.py` – orchestrator + Experiments A, B, C; writes `results.json`
- Change `SEED` to see the tie-break rate vary around 0.5 (binomial noise).
