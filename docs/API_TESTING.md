# API Security Testing

Two features target API-shaped targets specifically: OpenAPI-driven
discovery and scan profiles that pick an API-relevant module subset.

## OpenAPI/Swagger import

```bash
python3 main.py --headless --authorize \
  --targets https://api.example.test/v1/ \
  --openapi sample/openapi_sample.json \
  --scan-profile api
```

`core/openapi_importer.py` parses the spec (JSON or YAML, OpenAPI 3.x or
Swagger 2.0) into `Endpoint` objects — one per declared method per path,
including path/query parameter names — and merges them into the same
endpoint set that crawling/recon produce. It makes no network requests of its
own; it's pure file parsing. See [RECONNAISSANCE.md](RECONNAISSANCE.md) for
the exact output shape and `sample/openapi_sample.json` for a runnable
example (also used by `tests/test_openapi_importer.py`).

Base URL resolution: `--targets`'s first entry (via `base_url_override`)
takes priority over the spec's own `servers`/`host` section, so the same spec
file can be pointed at different environments without editing it.

## Scan profiles

`config/scan_profiles.yaml` defines named module subsets, applied only when
`--modules` is left at its default `all` (an explicit `--modules` list always
wins):

```yaml
profiles:
  web:
    modules: [xss, sqli, misconfig, open_redirect, path_traversal,
              file_inclusion_indicator, cors_misconfig, csrf,
              file_upload_testing, xxe]
  api:
    modules: [auth_bypass, bfla, idor, jwt_validation_weaknesses,
              cors_misconfig, rate_limit_bruteforce,
              graphql_specific_testing, business_logic_abuse,
              insecure_deserialization, ssrf]
```

`--scan-profile api` emphasizes authorization and data-handling checks
(`auth_bypass`, `bfla`, `idor`, `jwt_validation_weaknesses`) over
browser-facing checks like `xss`/`path_traversal`, which rarely apply to a
JSON API. `--scan-profile full` (the default) runs every enabled module, same
as not passing the flag at all.

## Function-level authorization — `modules/bfla.py`

Probes a small static list of common privileged paths (from
`config/payload_rules.yaml`'s `bfla.privileged_paths`) against every unique
`scheme://host:port` root in the discovered endpoint set, using the
*current* session. A `200` response whose body doesn't match a known error
indicator is flagged — see [DETECTION_MODULES.md](DETECTION_MODULES.md) for
why this is confidence-gated (0.45) by default. Combine with
[AUTHENTICATION.md](AUTHENTICATION.md) to test BFLA under a specific
low-privilege account rather than anonymously.

## Object-level authorization — `modules/idor.py`

Unchanged heuristic: mutates a sequential/numeric ID in the URL and compares
the response to the original. It does **not** currently perform a real
dual-session cross-tenant replay even when `config/auth.yaml`'s `secondary`
identity is configured — see [AUTHENTICATION.md](AUTHENTICATION.md) and
[ROADMAP.md](ROADMAP.md) for what that would require.
