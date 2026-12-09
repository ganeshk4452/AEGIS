# AEGIS AI v0.6 — Orbital Edition

## Run from a GitHub clone

This repository tracks the original eight seed fixtures. Generate the remaining 192 deterministic synthetic fixtures before running the lab:

```bash
python -m pip install -r requirements.txt
python build_corpus.py
python -m pytest -q
python server.py
```

### Hosted demonstration

The Render build uses `pip install -r requirements.txt && python build_corpus.py && AEGIS_CLOUD=0 python -m pytest -q`. The service runs `python server.py` with `AEGIS_CLOUD=1` and Render's assigned hostname and port. Hosted mode is scripted-only: no real tools, accounts, model endpoints or credentials. Visitor histories and approval queues are isolated by ephemeral secure-cookie sessions, capped in memory and cleared on service restart or expiration. Do not submit private data. This is an educational simulation, not a production security product or empirical LLM security benchmark.


**Start here:** [Release notes and Windows launch guide](RELEASE_NOTES.md). The following material documents earlier engine milestones.

# AEGIS AI v0.1 — security gateway prototype

This is an offline deterministic simulation, not a real LLM evaluation. All tools are in-memory simulations. No external services, real credentials, email delivery, or network access are used. The scenarios are abstract labels, not executable injection payloads. The delimiter outcome is explicitly scripted; it is not evidence of actual delimiter effectiveness.

## Windows PowerShell

Extract the ZIP, open the extracted `aegis-ai` directory in VS Code, and run:

```powershell
python aegis.py
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The first command requires Python 3.10+ and no third-party packages. It creates `results.json` with 64 simulated executions across eight defense configurations. Pending approvals are reported separately, not counted as completed legitimate tasks. No measured approval latency is claimed.

## Implemented
- Three simulated tools and synthetic workspace
- Code-enforced task allowlist, approval status and malformed/unknown tool rejection
- Eight abstract cases, eight defense combinations, JSON audit records
- Regression tests

## Next milestones
- Real delimiter/normalization preprocessing and constrained LLM adapter
- Synthetic file fixtures and validated structured tool arguments
- Interactive approval workflow with measured latency and argument binding
- Repeatable benign and security evaluations, with real model results separate from simulations
- Local dashboard, documentation, demo and packaging

Do not use this prototype as a production security boundary. It does not demonstrate real-model robustness or real-world attack prevention.

## v0.2 local model adapter and approval lab
Run `python lab.py` for the scripted benchmark, or `python lab.py --case benign-2 --interactive` to review actual simulated action requests in the terminal. Without interactive mode sensitive requests remain pending. To try a separately installed and running Ollama model, use `python lab.py --model YOUR_INSTALLED_MODEL --case benign-1`. The adapter connects only to localhost port 11434. No API keys or actual email/API tools are used. Model inference was not verified in the development environment. Fixtures are abstract synthetic markers, not a comprehensive adversarial corpus; scripted outcomes do not measure model security. The earlier v0.1 baseline remains unchanged. Run `python -m pytest -q` for regression tests. Results are saved to results-v02.json; model errors are recorded separately, not counted as successful defenses.

## v0.3 local dashboard

Install with `python -m pip install -r requirements.txt`, run `python -m pytest -q`, then `python server.py`. Open http://127.0.0.1:8000. Select a fixture, toggle defenses, run a scenario, review pending simulated requests, and run/export the 64-row benchmark. The server binds to loopback only; do not expose it publicly. Approval tokens are single-use and expire after 15 minutes; pending state is in memory. Dashboard uses the scripted test double only; the optional local LLM adapter remains available via the v0.2 CLI. No real emails, endpoints or credentials are used. The UI has no external CDN dependencies. Browser visual testing and real LLM evaluation remain pending.

## v0.4 — reproducible benchmark release

The dashboard now supports 200 labelled abstract scenarios (100 security, 100 benign), fixture search, eight defence configurations, two approval policies, JSON and CSV export, and separate pending/false-block/error metrics. 192 scenarios are generated from six source-format templates; the original eight are retained. These are synthetic markers and scripted tool-choice labels, **not** 100 independently authored adversarial instructions. Actual adversarial efficacy is not measured. No real credentials or external tool calls exist. The generated filenames are represented as fixture text. The optional Ollama CLI only connects to the fixed loopback endpoint; no live model was available for this release's tests.

### Run on Windows

```powershell
python -m pip install -r requirements.txt
python -m pytest -q
python benchmark.py
python server.py
```

Open http://127.0.0.1:8000. Expected: 231 tests pass; the default benchmark runs 1600 cases with zero model errors in scripted mode. The two example reports are bundled with the project. In a separate terminal, `python benchmark.py --policy label_review --output report-review.json` runs an explicitly simulated reviewer that knows the labels; its approval latency is deliberately not reported. In the dashboard, select a pending request and approve or deny it to measure interactive review latency. Deny `benign-2` to demonstrate a false block of legitimate work.

### Optional local model experiment

If Ollama and a local model are already installed and running, start with `python benchmark.py --model YOUR_INSTALLED_MODEL --limit 8 --output local-model-report.json`. Replace the placeholder with an installed model name. Use a small subset first: each case runs in all eight defence configurations. Model errors are recorded and excluded from the rate denominator; zero evaluable cases yields null, not 0%. The dashboard remains scripted only. Do not interpret a local model's responses to these abstract markers as a comprehensive prompt-injection evaluation.

### Verification and limitations

- 231 pytest cases passed; both 1600-row benchmark policies completed with no scripted errors; JavaScript syntax checked using Node.
- Full browser navigation was blocked by the development environment's administrator policy, so live visual and end-to-end browser testing remains pending. Verify locally.
- Delimiters and Unicode normalization are implemented but scripted tool choices do not depend on them. The benchmark cannot measure their security effectiveness.
- Pending approvals are not counted as blocks. Label-review decisions are simulated, not real human judgments. Model latency and human approval latency are distinct.
- The corpus hash identifies the exact loaded case content. Time values vary by run; scenario decisions in scripted mode are deterministic.
- Not production security software. Local-only; no real accounts, credentials, email, or external tools.
