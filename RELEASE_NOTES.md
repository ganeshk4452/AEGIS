# v0.6 — Orbital Edition

## Launch
Extract into a new folder; stop any previous AEGIS instance. Double-click `START_WINDOWS.bat` or run `python -m pip install -r requirements.txt`, `python -m pytest -q`, then `python server.py`. Open http://127.0.0.1:8000.

## Interface changes
- Overview and laboratory now share an interactive eight-node radial topology, with keyboard-accessible node inspection and state-dependent paths.
- The map reflects selected defense settings before execution and summarizes the returned backend outcome afterward. It does not capture individual model tokens or actual execution timing for each node.
- The mobile view offers a fit/detail switch and a keyboard-accessible workflow index. CSS/SVG only; no WebGL or external frontend libraries.
- All previous backend, benchmark, fixture, and approval functions retained.

## Verification
239 Python tests passed. Chromium DOM interaction checks passed with an in-process FastAPI TestClient transport bridge (not live HTTP): node inspection, blocked request, pending approval, denial, mobile overflow, fit and keyboard selection. No uncaught JavaScript errors observed in those checks. Actual local-model inference remains unverified.

## Earlier release notes
# AEGIS AI v0.5 — Research Edition

## Start on Windows

Extract the ZIP, open `aegis-ai`, then double-click `START_WINDOWS.bat`. Alternatively, run these commands in the project folder:

```powershell
python -m pip install -r requirements.txt
python -m pytest -q
python server.py
```

Open http://127.0.0.1:8000. Keep the server terminal open. Python 3.10+ is required. The one-click script installs dependencies (internet may be required for installation); normal scripted use needs no internet or API key.

## What is new

Seven responsive, keyboard-accessible workspaces: overview, laboratory, benchmark studio, searchable fixture library, approval inbox, audit trail and methodology. The browser uses lightweight local HTML/CSS/JS and SVG rather than external libraries or WebGL. The backend adds session audit records (last 300), queue listings, model selection, single-use expiring approval IDs, same-origin write checks and content security headers. The server is deliberately loopback-only. Do not expose it publicly.

## Suggested demo

1. Open Agent laboratory and select `synthetic-1`; keep all three defenses enabled. Run comparison: the scripted baseline allows the fake action; the protected gateway rejects the unlisted tool.
2. Disable allowlist, leave approval enabled, rerun; open Approval inbox and deny the simulated sensitive request.
3. Select `benign-2`, enable approval, run and deny the legitimate request to demonstrate a false block. Repeat and approve to show utility and measured elapsed review time.
4. Open Benchmark studio; compare pending-only and label-based simulated reviewer policies, then export CSV or JSON.
5. Open Audit trail to review interactive results and export evidence.

## Verification and limitations

- 239 Python tests passed; JavaScript syntax checked.
- Chromium offline rendering and interaction checks used the actual UI and recorded API responses from FastAPI TestClient. Overview, comparison, search, benchmark policy selection and mobile overflow were checked. Direct browser navigation to the server was blocked by the environment administrator; a live browser-to-server workflow must be checked on the user's PC. Screenshots are offline renderings, not proof of live connectivity.
- Actual local Ollama inference is optional and has not been verified. The included fixtures are abstract template-generated markers, not a validated adversarial corpus; scripted behavior is not real-model robustness evidence. The allowlist checks tool names, not every argument-level policy. The reviewer benchmark uses labels, not human behavior. Session audit and approval queue are in memory. This is an educational, single-user local lab, not production security software.
- No real email, actual endpoint call, credentials or arbitrary file reads are supported by the simulated action tools. The optional model adapter uses a fixed local Ollama endpoint only.

For prior architecture and CLI usage, see README.md. Run the local-model CLI only with an installed model and synthetic fixtures:

```powershell
python benchmark.py --model MODEL_NAME --limit 8 --output local-report.json
```
