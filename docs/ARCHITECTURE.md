# Architecture

BugPilot is a single-process Python pipeline: discover endpoints, run detection
modules against them, enrich and score what they find, then write reports. There
is no server, queue, or background worker — every run is one `main.py` invocation
that starts and finishes in the same process.

## Pipeline

```mermaid
flowchart TD
    A[CLI entry: bugpilot_cli.py / main.py --headless] --> B[core/scope.py\nauthorize_targets]
    B -->|AuthorizationError| X[exit 2, no request sent]
    B --> C[core/auth_session.py\nlogin / bearer token / session file]
    C --> D[core/recon.py\nheader + TLS + CVE-banner snapshot]
    C --> E[core/crawler.py\nin-scope link/robots/sitemap crawl]
    C --> F[core/openapi_importer.py\n--openapi spec import]
    D --> G
    E --> G[endpoint set\nmodels/endpoint_class.py]
    F --> G
    G --> H[core/scanner.py\nrun_modules via core/plugin_manager.py]
    H --> I{confidence >=\nmin_confidence?}
    I -->|no| Z[dropped]
    I -->|yes| J[core/scanner.py\n_enrich_finding:\nCWE name, CVSS reference,\nrisk score, response snapshot]
    J --> K[core/validator.py\ndeduplicate, optional --revalidate]
    K --> L{--validate-findings\nall/1,2,3/none}
    L -->|selected| M[core/lab_validator.py\nisolated replay check]
    L -->|none| N
    M --> N[core/reporter.py\nmarkdown / json / sarif]
    K --> O[core/diff_scan.py\n--baseline-findings compare]
```

Every HTTP call in every box above — recon, crawl, OpenAPI-sourced requests,
module probes, revalidation, lab validation — goes through the same
`Utils.http_request()` chokepoint in `core/utils.py`, which is the only place
that calls `core/ssrf_guard.py`. Nothing bypasses it.

## Module-by-module

1. **CLI entry** (`bugpilot_cli.py`): `scan`/`test`/`exploit`/`crawl`/`recon`/
   `list-modules` subcommands. `scan`/`test`/`exploit` shell out to
   `main.py --headless` with different flag combinations (see
   [CLI_REFERENCE.md](CLI_REFERENCE.md)); `crawl`/`recon` call `core/crawler.py`/
   `core/recon.py` directly in-process.
2. **Authorization** (`core/scope.py`): every target host, the configured
   `auth.yaml` login URL, and the `--lab-environment` URL (if it's an http(s)
   URL) are checked against `config/scope.txt` before anything else runs. See
   [SCOPE_AND_AUTHORIZATION.md](SCOPE_AND_AUTHORIZATION.md).
3. **Authenticated session** (`core/auth_session.py`): optional login POST,
   bearer token, or loaded session file — attaches cookies/headers to the
   shared `requests.Session` so every later request carries them. See
   [AUTHENTICATION.md](AUTHENTICATION.md).
4. **Discovery** (`core/recon.py`, `core/crawler.py`, `core/openapi_importer.py`):
   three independent sources of `Endpoint` objects, deduplicated by URL before
   scanning. See [RECONNAISSANCE.md](RECONNAISSANCE.md).
5. **Scanning** (`core/scanner.py` + `core/plugin_manager.py` + `modules/*.py`):
   runs each enabled module/plugin against the endpoint set, drops findings
   below `min_confidence`, and enriches survivors with CWE/CVSS/risk-score
   fields. See [DETECTION_MODULES.md](DETECTION_MODULES.md).
6. **Validation** (`core/validator.py`): dedup by normalized type + path +
   payload, optional `--revalidate` re-check. See
   [RISK_SCORING.md](RISK_SCORING.md) for how confidence and risk score relate.
7. **Lab validation** (`core/lab_validator.py`): optional, selects a subset of
   findings and replays them against a declared lab target with a
   per-type-specific check. See [LAB_GUIDE.md](LAB_GUIDE.md).
8. **Reporting** (`core/reporter.py`): writes `report.md`, `findings.json`,
   `context.json`, `endpoints.json`, `session.json`, and optionally
   `results.sarif`/`lab_validation_results.json`/`differential_scan.json`. See
   [REPORTING.md](REPORTING.md).
9. **Differential scan** (`core/diff_scan.py`): optional comparison against a
   baseline `findings.json`, driving `--fail-on-new-findings`.

## What `scan`/`test`/`exploit` actually add

| Command | Discovery + modules | `--revalidate` | `--validate-findings` |
|---|---|---|---|
| `scan` | yes | no | `none` |
| `test` | yes | yes | `none` |
| `exploit` | yes | yes | `all` |

This is implemented, not just documented: `bugpilot_cli.py`'s `_test_like_command`
forwards `--revalidate` for both `test` and `exploit`, and `--validate-findings
all` only for `exploit` — see [CLI_REFERENCE.md](CLI_REFERENCE.md). There is no
separate "exploitation engine"; `exploit` is a staged
detect → confirm-reproduction → lab-validate pipeline over the same modules.
