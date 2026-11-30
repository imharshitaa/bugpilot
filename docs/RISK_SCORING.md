# Risk Scoring & Vulnerability Intelligence

Every finding that survives the confidence gate gets a numeric risk score
(`core/risk_scorer.py`) plus static vulnerability-intelligence metadata
(`core/vuln_intel.py`), both attached during `Scanner._enrich_finding`.

## Risk score formula

```
SEVERITY_BASE = {"critical": 90, "high": 75, "medium": 50, "low": 25}

score = (base * 0.6)
      + (confidence * 100 * 0.25)
      + (evidence_factor * 100 * 0.15)
      + endpoint_boost

evidence_factor = min(len(evidence) / 300.0, 1.0)
endpoint_boost  = 10 if endpoint contains one of
                   {admin, auth, login, payment, billing, account}
                  else 0
```

Thresholds map the score back to a risk tier:

| Score | Tier |
|---|---|
| >= 85 | critical |
| >= 70 | high |
| >= 45 | medium |
| else | low |

This tier is independent of the module's default `severity` — a `medium`
module finding with strong evidence on an `/account` endpoint can score
higher than a `high` module finding with thin evidence elsewhere. Both the
raw score and the computed tier are included in every report format.

## CWE names and CVSS reference

`core/vuln_intel.py` is static and local — it makes no network calls, so it
works offline and in CI, and it is never presented as a live feed:

- `CWE_INFO`: maps each CWE id already used by the modules
  (see [DETECTION_MODULES.md](DETECTION_MODULES.md)) to its name, attached to
  findings as `cwe_name`.
- `CVSS_REFERENCE`: maps each `normalized_type` (e.g. `sql_injection`,
  `ssrf`) to a **representative** CVSS v3.1 vector/base score for that
  vulnerability *class* — explicitly a reference value for the category, not
  a per-instance or per-CVE score. Attached as `cvss_vector`/`cvss_score`.

## Banner-to-CVE matching

`config/known_software_cves.yaml` is a small, dated, curated snapshot:
`Server`/`X-Powered-By` banner substrings mapped to known CVE ids with their
public CVSS/EPSS/KEV-listed values as of the snapshot date, e.g.:

```yaml
- banner_contains: "Apache/2.4.49"
  cve: "CVE-2021-41773"
  cvss_score: 7.5
  epss_score: 0.94
  kev_listed: true
  snapshot_date: "2024-01-01"
  source: "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
```

`core/recon.py`'s header recon substring-matches the live `Server`/
`X-Powered-By` response headers against this file and attaches matches as
`cve_matches` (see [RECONNAISSANCE.md](RECONNAISSANCE.md) for the full
shape). This is intentionally **not** a live NVD/EPSS/KEV query — doing that
would require outbound network egress to a third-party service on every scan,
which this project avoids making implicit. Treat `cve_matches` as a
point-in-time hint to manually verify, not a live vulnerability feed; update
`config/known_software_cves.yaml` yourself if you need current data.

## Testing

`tests/test_vuln_intel.py` covers the CWE/CVSS lookups and the banner→CVE
matching logic directly.
