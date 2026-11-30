"""
bfla.py
-------
Detects Broken Function-Level Authorization (BFLA): privileged-looking
routes that are reachable under the current (possibly unauthenticated or
low-privilege) session.

HOW IT WORKS:
1. Derive each unique scheme://host:port root from the discovered endpoints.
2. For each root, probe a small static list of common privileged paths with
   the current session (no credential tampering, no exploitation).
3. A 200 response whose body doesn't match a known error indicator is
   flagged -- the route is reachable without the expected authorization.
"""

from urllib.parse import urlsplit, urlunsplit

from models.severity import get_severity
from models.prompts import MITIGATIONS, EXPLOIT_METHODS, REFERENCES
from models.false_positive import is_false_positive


def _host_root(url):
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def run(endpoints, utils, payload_rules):
    findings = []
    rules = payload_rules.get("bfla", {})
    privileged_paths = rules.get("privileged_paths", [])
    error_indicators = [i.lower() for i in rules.get("error_indicators", [])]

    roots = []
    for ep in endpoints:
        root = _host_root(ep.url)
        if root and root not in roots:
            roots.append(root)

    for root in roots:
        for path in privileged_paths:
            url = root + path
            resp = utils.http_request(url)
            if not resp or resp.status_code != 200:
                continue

            text = resp.text.lower()
            if any(indicator in text for indicator in error_indicators):
                continue

            evidence = resp.text[:200]
            if is_false_positive(evidence):
                continue

            findings.append({
                "type": "bfla",
                "cwe": "CWE-862",
                "severity": get_severity("bfla"),
                "endpoint": url,
                "payload": "N/A",
                "evidence": evidence,
                "confidence": 0.45,
                "mitigation": MITIGATIONS["bfla"],
                "exploitation_methods": "\n- " + "\n- ".join(EXPLOIT_METHODS["bfla"]),
                "references": REFERENCES["bfla"],
            })

    return findings
