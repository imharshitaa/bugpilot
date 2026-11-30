# Reporting

`core/reporter.py` builds Markdown, JSON, and SARIF output from the same
enriched finding list — the same fields in every format, no format-specific
data loss.

## Common per-finding fields

Every finding carries (after `Scanner._enrich_finding`): `type`,
`normalized_type`, `severity`, `confidence`, `endpoint`, `method`, `evidence`,
`cwe_name`, `cvss_vector`, `cvss_score`, `risk_score`, `risk_tier` (see
[RISK_SCORING.md](RISK_SCORING.md)), and, when `--revalidate` was used,
`reproduced`.

## Reproduction command

Each finding gets a reconstructed `curl` command built from its own
endpoint/method/payload fields — e.g.:

```
curl -X GET 'https://example.test/search?q=%3Cscript%3Ealert(1)%3C/script%3E'
```

This is a best-effort reconstruction from data the scanner already recorded
for that request, not a captured raw request — it's meant to let a human
quickly re-run the same shape of request, not to guarantee byte-for-byte
replay (headers like cookies/bearer tokens from `AuthSession` are not
embedded in the command; re-add `-H`/`-b` manually if the original request
was authenticated).

## Output formats

- **Markdown** (`report.md`): human-readable, grouped by severity, includes
  the reproduction command and CWE/CVSS line per finding.
- **JSON** (`findings.json`): the full structured finding list, suitable for
  feeding into `--baseline-findings` on a later run (see
  [CLI_REFERENCE.md](CLI_REFERENCE.md)) or custom tooling.
- **SARIF** (`results.sarif`): one `rule` per `normalized_type`, with
  `properties.tags` including the CWE id, for consumption by SARIF-aware
  tools (e.g. GitHub code scanning).

`--formats` controls which of these are written; all three are independent
views of the same finding list, generated in one pass, selected via
`--formats markdown,json,sarif` (comma-separated, any subset).

## Testing

Covered by `tests/test_reporter.py` (format generation) and indirectly by
`tests/test_lab_integration.py`, which runs a real scan against `labapp` and
inspects the resulting files.
