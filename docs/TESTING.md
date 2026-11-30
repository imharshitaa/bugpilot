# Testing

## Running the suite

```bash
pip install -e .[test]
pytest -q
```

Current state: **144 tests passing**, 0 failures, ~7s locally. There are 17
test files under `tests/`, covering the scope/SSRF gate, every detection
module, the plugin manager (both builtin and external-file loading), the
reporter's three output formats, the risk scorer, differential scanning,
authenticated sessions, OpenAPI import, and a full end-to-end run against
`labapp/`.

## What's covered where

- **`tests/test_scope.py`, `tests/test_ssrf_guard.py`** — authorization gate
  and SSRF/redirect protection, unchanged and re-verified this round. See
  [SCOPE_AND_AUTHORIZATION.md](SCOPE_AND_AUTHORIZATION.md) and
  [SSRF_PROTECTION.md](SSRF_PROTECTION.md).
- **`tests/test_auth_session.py`** — login flow, bearer token, session
  save/load, against `labapp`'s `/login` → `/account` routes. See
  [AUTHENTICATION.md](AUTHENTICATION.md).
- **`tests/test_openapi_importer.py`** — parses `sample/openapi_sample.json`
  into the expected `Endpoint` list. See [RECONNAISSANCE.md](RECONNAISSANCE.md).
- **`tests/test_bfla.py`** — against `labapp`'s `/admin` bait route. See
  [DETECTION_MODULES.md](DETECTION_MODULES.md).
- **`tests/test_vuln_intel.py`** — CWE/CVSS lookups, banner→CVE matching. See
  [RISK_SCORING.md](RISK_SCORING.md).
- **`tests/test_diff_scan.py`** — severity-breakdown diffing and the
  `--fail-on-new-findings` exit code.
- **`tests/test_validator.py`** — `revalidate()` reproducibility logic and
  the improved dedup key.
- **`tests/test_cli_exit_codes.py`** — confirms `test`/`exploit` forward
  `--revalidate` (and `exploit` additionally `--validate-findings all`) as
  described in [CLI_REFERENCE.md](CLI_REFERENCE.md).
- **`tests/test_lab_integration.py`** — a real scan against `labapp`,
  asserting the confidence-gate split from
  [DETECTION_MODULES.md](DETECTION_MODULES.md) and inspecting generated
  report files (see [REPORTING.md](REPORTING.md)).
- **`tests/test_plugin_manager.py`** — both plugin-loading paths from
  [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md).
- Remaining files cover each detection module individually and the reporter.

## CI

`.github/workflows/ci.yml` installs the package with the `test` extra and
runs `pytest -q` on every push/PR — no Docker daemon is assumed available,
so `--lab-auto-docker` (see [LAB_GUIDE.md](LAB_GUIDE.md)) is not exercised in
CI; lab-integration tests invoke `labapp/app.py` directly instead.

## Adding a test for a new module or feature

Follow the existing per-module test pattern: start (or reuse) `labapp` in a
pytest fixture, hit the relevant route(s) with `Utils`/the module's `run()`
directly, and assert on the returned finding's `type`/`severity`/
`confidence`/`evidence` — not on log output or printed text.
