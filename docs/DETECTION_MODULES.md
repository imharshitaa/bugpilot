# Detection Modules

All 19 built-in modules live in `modules/*.py` and are registered in
`config/modules.yaml`. Every module exposes the same contract:

```python
def run(endpoints, utils, payload_rules):
    ...
    return [finding_dict, ...]
```

`core/scanner.py`'s `Scanner.run_modules()` loads each enabled module via
`core/plugin_manager.py`, calls `run()`, drops any finding whose `confidence`
is below `config/settings.yaml`'s `scanner.min_confidence` (default `0.6`),
then enriches survivors with `normalized_type`, `cwe_name`, `cvss_vector`/
`cvss_score` (`core/vuln_intel.py`), a risk score (`core/risk_scorer.py`), a
response snapshot, and lab-validation guidance text — see
[ARCHITECTURE.md](ARCHITECTURE.md).

No module reports a finding from a keyword/string match alone — each requires
an observed behavioral difference (reflected payload, differing status/body,
redirect target, missing header, etc.), and several additionally run through
`models/false_positive.py` before being returned.

## Module list

| Module | CWE | Default severity | What it checks |
|---|---|---|---|
| `xss` | CWE-79 | medium | Reflected payload markers in response body. |
| `sqli` | CWE-89 | high | SQL error signatures after payload injection. |
| `ssrf` | CWE-918 | high | Internal-host payload indicators in response. |
| `auth_bypass` | CWE-862 | critical | Missing authentication/access-control indicators. |
| `misconfig` | CWE-16 | low | Missing security headers (CSP, X-Frame-Options, etc.). |
| `idor` | CWE-639 | high | Differing response after mutating a sequential/object ID. |
| `bfla` | CWE-862 | high | Common privileged paths (`/admin`, `/api/admin`, ...) reachable under the current session. |
| `open_redirect` | CWE-601 | medium | Unvalidated redirect target behavior. |
| `path_traversal` | CWE-22 | high | Directory-traversal error/indicator patterns. |
| `file_inclusion_indicator` | CWE-98 | high | File-inclusion error patterns. |
| `cors_misconfig` | CWE-942 | medium | Reflected `Origin` + `Access-Control-Allow-Credentials: true`. |
| `csrf` | CWE-352 | medium | Forms missing a recognized anti-CSRF token field. |
| `rate_limit_bruteforce` | CWE-307 | medium | Lack of throttling/lockout on repeated requests. |
| `jwt_validation_weaknesses` | CWE-347 | high | Weak JWT handling/validation indicators. |
| `insecure_deserialization` | CWE-502 | high | Deserializer error signatures. |
| `business_logic_abuse` | CWE-840 | medium | Tampered business values (price/quantity) echoed back/accepted. |
| `graphql_specific_testing` | — | medium | GraphQL introspection/schema exposure. |
| `file_upload_testing` | CWE-434 | high | Missing client-side upload restrictions. |
| `xxe` | CWE-611 | high | XML entity/parser error signatures. |

## Detection confidence — read this before trusting a "clean" scan

The following modules are **heuristic by design** and score below the
default `0.6` gate, so they're suppressed from the default report unless you
lower `min_confidence`:

| Module | Confidence | Why it's heuristic |
|---|---|---|
| `idor` | 0.5 | A differing response for a sequential ID is suggestive, not proof of an authorization flaw. |
| `bfla` | 0.45 | A reachable privileged-looking path is suspicious, not a confirmed authorization bypass — some apps intentionally expose an admin login page to anonymous users. |
| `csrf` | 0.55 | Absence of a recognized token field name doesn't rule out other CSRF defenses (e.g. SameSite cookies). |
| `auth_bypass` | 0.4 | Based on response-shape comparison, not a confirmed bypass. |
| `business_logic_abuse` | 0.5 | Value echoing alone is weak evidence of a real logic flaw. |
| `rate_limit_bruteforce` | 0.55 | Behavioral/statistical; can't rule out app-level controls like CAPTCHA. |
| `file_upload_testing` | 0.4 | Missing a client-side `accept` attribute is not itself a server-side control. |

Everything else (`misconfig`, `xss`, `sqli`, `open_redirect`, `cors_misconfig`,
`path_traversal`, `ssrf`, `xxe`, `jwt_validation_weaknesses`,
`insecure_deserialization`, `graphql_specific_testing`,
`file_inclusion_indicator`) scores at or above `0.6` and shows up by default.
`tests/test_lab_integration.py` asserts this split explicitly against the
bundled lab app.

Treat every finding — gated or not — as a lead to verify manually, not a
confirmed vulnerability. `--revalidate` (see [CLI_REFERENCE.md](CLI_REFERENCE.md))
re-checks reproducibility but does not replace manual review.

## Extending with your own module

See [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md).
