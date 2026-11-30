"""
validator.py
-------------
Validates and cleans findings before reporting.
"""

from urllib.parse import urlsplit, urlunsplit


class Validator:
    def trim_evidence(self, text):
        return text[:300] + "..." if len(text) > 300 else text

    def _dedup_key(self, finding):
        endpoint = finding.get("endpoint", "unknown")
        if endpoint and endpoint != "unknown":
            parts = urlsplit(endpoint)
            endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))

        return (
            str(finding.get("normalized_type") or finding.get("type", "unknown")).lower(),
            endpoint,
            finding.get("payload", "N/A"),
        )

    def deduplicate(self, findings):
        unique = []
        seen = set()

        for finding in findings:
            key = self._dedup_key(finding)
            if key not in seen:
                seen.add(key)
                unique.append(finding)

        return unique

    def revalidate(self, finding, utils):
        """Re-send the finding's endpoint once more and check whether the
        recorded evidence still reproduces. Sets finding['reproduced'] and,
        when reproduced, nudges confidence up slightly (capped at 1.0)."""
        endpoint = finding.get("endpoint")
        evidence = finding.get("evidence") or ""
        if not endpoint or not evidence:
            finding["reproduced"] = False
            return finding

        response = utils.http_request(endpoint)
        if not response:
            finding["reproduced"] = False
            return finding

        needle = evidence[:80]
        reproduced = bool(needle) and needle in response.text
        finding["reproduced"] = reproduced

        if reproduced:
            try:
                confidence = float(finding.get("confidence", 0.6))
            except (TypeError, ValueError):
                confidence = 0.6
            finding["confidence"] = min(1.0, confidence + 0.1)

        return finding
