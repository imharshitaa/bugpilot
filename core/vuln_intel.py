"""Static vulnerability intelligence enrichment.

Everything here is local/offline reference data bundled with the repo --
there is no live NVD/EPSS/KEV/CVE API call anywhere in this module. That is
a deliberate choice: BugPilot's modules detect generic vulnerability
*classes* (e.g. "reflected XSS"), not specific CVE-tagged software versions,
so CVSS_REFERENCE gives a representative severity reference for the class,
not an instance-specific CVE score. The one place this module *does* match
real per-finding data is `match_banner_cves`, which checks recon-captured
Server/X-Powered-By banners against a small dated snapshot in
config/known_software_cves.yaml -- also explicitly labeled as a static
snapshot, not a live feed.
"""

import os

from core.utils import load_yaml

CWE_INFO = {
    "CWE-16": "Configuration",
    "CWE-22": "Path Traversal",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-98": "Improper Control of Filename for Include/Require Statement",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-284": "Improper Access Control",
    "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-601": "URL Redirection to Untrusted Site (Open Redirect)",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-639": "Authorization Bypass Through User-Controlled Key (IDOR)",
    "CWE-840": "Business Logic Errors",
    "CWE-862": "Missing Authorization",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
}

# Representative CVSS v3.1 vector/base score per vulnerability class.
# Reference severity for the category -- not a specific CVE's score.
CVSS_REFERENCE = {
    "xss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "base_score": 6.1},
    "sqli": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base_score": 9.8},
    "ssrf": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "base_score": 8.6},
    "auth_bypass": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base_score": 9.8},
    "misconfig": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", "base_score": 5.3},
    "idor": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", "base_score": 7.1},
    "open_redirect": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "base_score": 4.3},
    "path_traversal": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "base_score": 7.5},
    "file_inclusion_indicator": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "base_score": 8.6},
    "cors_misconfig": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", "base_score": 4.3},
    "csrf": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "base_score": 4.3},
    "rate_limit_bruteforce": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base_score": 5.3},
    "jwt_validation_weaknesses": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "base_score": 8.6},
    "insecure_deserialization": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "base_score": 9.8},
    "business_logic_abuse": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N", "base_score": 7.7},
    "graphql_specific_testing": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "base_score": 5.3},
    "file_upload_testing": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "base_score": 8.8},
    "xxe": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "base_score": 7.5},
    "bfla": {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "base_score": 8.1},
}

_known_cves_cache = None


def cwe_name(cwe_id):
    return CWE_INFO.get(str(cwe_id), "")


def cvss_reference(normalized_type):
    return CVSS_REFERENCE.get(normalized_type)


def _load_known_cves(path="config/known_software_cves.yaml"):
    global _known_cves_cache
    if _known_cves_cache is not None:
        return _known_cves_cache
    if not os.path.exists(path):
        _known_cves_cache = []
        return _known_cves_cache
    data = load_yaml(path) or {}
    _known_cves_cache = data.get("known_cves", [])
    return _known_cves_cache


def match_banner_cves(server_banner=None, powered_by_banner=None, path="config/known_software_cves.yaml"):
    """Match recon-captured Server/X-Powered-By banners against the static,
    dated snapshot in config/known_software_cves.yaml. Returns a list of
    matching entries, or [] if nothing matches or no banner was captured."""
    banners = [b for b in (server_banner, powered_by_banner) if b]
    if not banners:
        return []

    matches = []
    for entry in _load_known_cves(path):
        marker = entry.get("banner_contains", "")
        if marker and any(marker.lower() in banner.lower() for banner in banners):
            matches.append(entry)
    return matches
