# Reconnaissance & Discovery

BugPilot builds its endpoint set from up to three independent sources before
any detection module runs: header/TLS recon, link crawling, and OpenAPI
import. All three go through `Utils.http_request()`, so they're
scope/SSRF-guarded like everything else.

## Header & TLS recon — `core/recon.py`

`Recon.analyze_headers(url)` issues one request and returns:

```json
{
  "target": "https://example.test/",
  "scheme": "https",
  "host": "example.test",
  "port": 443,
  "resolved_ips": ["203.0.113.10"],
  "server": "Apache/2.4.49 (Unix)",
  "powered_by": "Unknown",
  "status_code": 200,
  "content_type": "text/html",
  "content_length": 1234,
  "security_headers": {
    "Strict-Transport-Security": null,
    "X-Content-Type-Options": null,
    "Content-Security-Policy": null,
    "X-Frame-Options": null,
    "Referrer-Policy": null,
    "Permissions-Policy": null
  },
  "tls": { "subject_cn": "example.test", "issuer": "...", "san_count": 3 },
  "cve_matches": [
    {
      "banner_contains": "Apache/2.4.49",
      "cve": "CVE-2021-41773",
      "cvss_score": 7.5,
      "epss_score": 0.94,
      "kev_listed": true,
      "snapshot_date": "2024-01-01",
      "source": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
    }
  ]
}
```

- `tls` is only populated for `https://` targets (a direct TLS handshake via
  the standard library `ssl` module, not a request through the scanner's
  session).
- `cve_matches` only appears when `Server`/`X-Powered-By` substring-matches an
  entry in `config/known_software_cves.yaml` — see
  [RISK_SCORING.md](RISK_SCORING.md) for why this is a static snapshot, not a
  live feed.

## Crawling — `core/crawler.py`

`Crawler.crawl(base_url)`:

1. Seeds from `robots.txt` (`Sitemap:`/`Allow:`/`Disallow:` lines) and
   `/sitemap.xml`.
2. BFS over same-host (and, by default, subdomain) links extracted from
   `<a href>`, `<script src>`, `<link href>`, plus a regex pass for
   `/api/...`-shaped strings embedded in HTML/JS.
3. Stops at `config/settings.yaml`'s `crawler.max_depth` (default `1`) and
   `crawler.max_links` (default `20`).

Output is a flat list of discovered URLs (strings), later wrapped into
`Endpoint` objects by `main.py`'s `convert_to_endpoints()`.

## OpenAPI/Swagger import — `core/openapi_importer.py`

`import_endpoints(path, base_url_override=None)` parses a JSON or YAML
OpenAPI 3.x or Swagger 2.0 spec file (pure parsing, no network calls) into a
list of `Endpoint` objects — one per method defined on each path:

```json
[
  {"url": "https://api.example.test/v1/users", "method": "GET", "params": {"page": ""}},
  {"url": "https://api.example.test/v1/users", "method": "POST", "params": null},
  {"url": "https://api.example.test/v1/users/{id}", "method": "GET", "params": {"id": ""}},
  {"url": "https://api.example.test/v1/users/{id}", "method": "DELETE", "params": {"id": ""}}
]
```

Base URL resolution order: explicit `base_url_override` (main.py passes the
first `--targets` entry) → spec's `servers[0].url` (v3) → spec's
`host`/`schemes`/`basePath` (v2). Raises `FileNotFoundError` for a missing
file and `ValueError` for a spec with no `paths` section or an unresolvable
base URL. Wired in via `--openapi <path>`; see
[API_TESTING.md](API_TESTING.md) and `sample/openapi_sample.json` for a
runnable example, tested in `tests/test_openapi_importer.py`.

## Merging

`main.py` deduplicates all three sources by URL (last one wins on collision)
before handing the combined `Endpoint` list to `core/scanner.py`.
