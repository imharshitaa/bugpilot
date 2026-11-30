# Installation

## Requirements

- Python >= 3.9
- No external services, databases, or Docker required for the core CLI.
  Docker is only used optionally by `--lab-auto-docker` (see
  [LAB_GUIDE.md](LAB_GUIDE.md)).

## Install

```bash
git clone https://github.com/imharshitaa/bugpilot.git
cd bugpilot
python3 -m venv venv
source venv/bin/activate
pip install -e .[test,demo]
```

`pyproject.toml` defines the dependency set:

- Core runtime: `requests`, `beautifulsoup4`, `PyYAML`, `urllib3`, `rich`.
- `test` extra: `pytest`, `Flask` (needed to run the bundled `labapp/` lab
  during the test suite).
- `demo` extra: `fastapi`, `uvicorn` (used only by the optional
  `backend/server.py` WebSocket bridge, not by the CLI itself).

`requirements.txt` is kept in sync as a secondary install path, but
`pip install -e .[test,demo]` is the preferred route since it also registers
the `bugpilot` console script (`[project.scripts]` in `pyproject.toml`).

No new third-party dependencies were introduced by the authenticated-scanning,
OpenAPI-import, BFLA, or vulnerability-intelligence features — they reuse
`requests`, `PyYAML`, and the standard library only.

## Verify the install

```bash
python -m labapp.app &          # serves the bundled vulnerable lab on :5000
bugpilot scan http://127.0.0.1:5000 --authorize
```

This should produce `reports/output/run_<timestamp>/` with `report.md` and
`findings.json` inside it.

## Running the tests

```bash
pytest -q
```

See [TESTING.md](TESTING.md) for what the suite covers.

## Serving the product page locally

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory .
```

Then open `http://127.0.0.1:8080/product-page-bugpilot/`. The embedded
terminal there is a client-side scripted simulation only — see
[../product-page-bugpilot/app.js](../product-page-bugpilot/app.js)'s header
comment. It does not invoke the real CLI.
