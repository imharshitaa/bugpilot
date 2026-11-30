# BugPilot

BugPilot is a modular application-security testing CLI for **authorized** web/API testing. It
runs recon/crawl/OpenAPI-import -> module-based vulnerability checks -> risk scoring -> reporting,
and ships with an authorization/scope guard, SSRF protection, and a bundled local vulnerable app
so you can try it safely without touching any external target.

This is a personal, independent open-source project. It is not affiliated with, and shares no
code or architecture with, any employer or proprietary codebase.

## What's implemented

- **Scope and SSRF enforcement** — a scope allowlist plus an SSRF guard that blocks
  private/loopback/metadata addresses on every request and every redirect hop, unless the target
  host is explicitly authorized. See [docs/SCOPE_AND_AUTHORIZATION.md](docs/SCOPE_AND_AUTHORIZATION.md)
  and [docs/SSRF_PROTECTION.md](docs/SSRF_PROTECTION.md).
- **Authenticated scanning** — configurable login flow, bearer tokens, and session persistence.
  See [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md).
- **API security testing** — OpenAPI/Swagger import as a discovery source, plus web/api scan
  profiles. See [docs/API_TESTING.md](docs/API_TESTING.md).
- **19 detection modules** covering XSS, SQLi, SSRF, auth bypass, IDOR, BFLA, open redirect, path
  traversal, CORS misconfiguration, CSRF, rate limiting, JWT weaknesses, insecure deserialization,
  business logic abuse, GraphQL introspection, file upload handling, and more, with a confidence
  gate that suppresses heuristic-only findings by default. See
  [docs/DETECTION_MODULES.md](docs/DETECTION_MODULES.md).
- **A real `scan` / `test` / `exploit` staging** — `test` adds reproducibility revalidation,
  `exploit` adds isolated lab validation on top of that. See
  [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md).
- **Risk scoring and static vulnerability intelligence** (CWE names, representative CVSS
  reference, a local banner-to-known-CVE snapshot — not a live feed). See
  [docs/RISK_SCORING.md](docs/RISK_SCORING.md).
- **Differential scanning** against a prior baseline, with a CI-friendly fail-on-new-findings exit
  code.
- **Markdown, JSON, and SARIF reporting**, including a reconstructed reproduction command per
  finding. See [docs/REPORTING.md](docs/REPORTING.md).
- **A plugin system** supporting both built-in and external-file detectors, with a worked example
  plugin. See [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md).
- **144 passing pytest tests** and a working GitHub Actions CI workflow that runs the suite plus a
  real authorized scan against the bundled lab app. See [docs/TESTING.md](docs/TESTING.md).

## Known limitations

See [docs/ROADMAP.md](docs/ROADMAP.md) for the full, honestly-maintained list. The headline item:
`config/auth.yaml` supports a `secondary` identity, but no module performs a real dual-session
cross-tenant BOLA replay with it yet — `idor`/`bfla` run their existing single-session heuristics
regardless.

## Quick start

```bash
git clone https://github.com/imharshitaa/bugpilot.git
cd bugpilot
python3 -m venv venv
source venv/bin/activate
pip install -e .[test,demo]
```

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for details on dependency groups and verifying the
install against the bundled lab app.

## Try it safely

```bash
python -m labapp.app &
bugpilot scan http://127.0.0.1:5000 --authorize
```

`labapp/` is a small Flask app with intentional, well-understood vulnerabilities plus an
authenticated `/account` route and a BFLA-bait `/admin` route, used by the test suite, CI, and the
walkthroughs in `docs/`. See [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md).

## Documentation

| Topic | Doc |
|---|---|
| Pipeline/architecture overview | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Install & setup | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| Full CLI/flag reference | [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) |
| Recon, crawling, OpenAPI import | [docs/RECONNAISSANCE.md](docs/RECONNAISSANCE.md) |
| All detection modules + confidence gating | [docs/DETECTION_MODULES.md](docs/DETECTION_MODULES.md) |
| Authenticated scanning | [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) |
| API-focused testing | [docs/API_TESTING.md](docs/API_TESTING.md) |
| Scope/authorization model | [docs/SCOPE_AND_AUTHORIZATION.md](docs/SCOPE_AND_AUTHORIZATION.md) |
| SSRF protection | [docs/SSRF_PROTECTION.md](docs/SSRF_PROTECTION.md) |
| Risk scoring & vuln intel | [docs/RISK_SCORING.md](docs/RISK_SCORING.md) |
| Report formats | [docs/REPORTING.md](docs/REPORTING.md) |
| Writing plugins | [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) |
| Local vulnerable lab | [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md) |
| Test suite & CI | [docs/TESTING.md](docs/TESTING.md) |
| Known gaps / future work | [docs/ROADMAP.md](docs/ROADMAP.md) |

## Product page

`product-page-bugpilot/index.html` (served at
`https://imharshitaa.github.io/bugpilot/product-page-bugpilot/`) is the public product page: an
overview of BugPilot's capabilities, detection modules, authorization/SSRF model, example
finding/report shapes, scanning architecture, install instructions, and an embedded terminal.
**The embedded terminal is a scripted simulation only** — it runs entirely client-side, makes no
network requests, and does not invoke the real scanner. A persistent banner on the page states
this. For a real scan, run the CLI locally as shown above.

Local preview:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory .
```

Then open `http://127.0.0.1:8080/product-page-bugpilot/`.

## Authorization notice

Only use BugPilot against systems you are explicitly authorized to test. The scope guard and SSRF
protection exist to make accidental out-of-scope testing hard, not to make unauthorized testing
easy — they are not a substitute for having real authorization.
