"""Example external (researcher-defined) BugPilot plugin.

Loaded via config/plugins.yaml's `source: python_file` path, not from the
`modules/` package -- this proves the external-plugin loading contract in
core/plugin_manager.py actually works. Disabled by default; enable it by
setting `enabled: true` under `custom_header_check` in config/plugins.yaml.

Every plugin, builtin or external, must expose a module-level
`run(endpoints, utils, payload_rules)` function returning a list of finding
dicts shaped like every other module's output (see modules/misconfig.py for
the simplest reference implementation).
"""

from models.false_positive import is_false_positive

DEBUG_HEADER = "X-Debug-Mode"


def run(endpoints, utils, payload_rules):
    findings = []

    for ep in endpoints:
        resp = utils.http_request(ep.url)
        if not resp:
            continue

        value = resp.headers.get(DEBUG_HEADER)
        if not value:
            continue

        evidence = f"{DEBUG_HEADER}: {value}"
        if is_false_positive(evidence):
            continue

        findings.append({
            "type": "custom_header_check",
            "cwe": "CWE-16",
            "severity": "low",
            "endpoint": ep.url,
            "payload": "N/A",
            "evidence": evidence,
            "confidence": 0.7,
            "mitigation": "Remove debug/diagnostic headers before deploying to production.",
            "exploitation_methods": "\n- Inspect response headers for diagnostic information disclosure.",
            "references": "https://owasp.org/www-project-secure-headers/",
        })

    return findings
