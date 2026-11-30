"""Tests for core/validator.py: finding deduplication, evidence trimming,
and re-validation (reproducibility re-checks)."""

import pytest

from core.validator import Validator


class _FakeResponse:
    def __init__(self, text):
        self.text = text


class _FakeUtils:
    def __init__(self, response_text=None):
        self._response_text = response_text

    def http_request(self, url, **kwargs):
        if self._response_text is None:
            return None
        return _FakeResponse(self._response_text)


def test_deduplicate_removes_exact_type_endpoint_payload_duplicates():
    validator = Validator()
    findings = [
        {"type": "xss", "endpoint": "http://a/", "payload": "<x>", "evidence": "first"},
        {"type": "xss", "endpoint": "http://a/", "payload": "<x>", "evidence": "duplicate"},
        {"type": "xss", "endpoint": "http://a/", "payload": "<y>", "evidence": "different payload"},
    ]

    result = validator.deduplicate(findings)

    assert len(result) == 2
    assert result[0]["evidence"] == "first"
    assert result[1]["payload"] == "<y>"


def test_deduplicate_preserves_first_occurrence_order():
    validator = Validator()
    findings = [
        {"type": "sqli", "endpoint": "http://a/", "payload": "1"},
        {"type": "xss", "endpoint": "http://b/", "payload": "2"},
        {"type": "sqli", "endpoint": "http://a/", "payload": "1"},
    ]

    result = validator.deduplicate(findings)

    assert [f["type"] for f in result] == ["sqli", "xss"]


def test_deduplicate_treats_missing_fields_as_defaults():
    validator = Validator()
    findings = [{"evidence": "no type/endpoint/payload keys"}, {"evidence": "another"}]

    result = validator.deduplicate(findings)

    assert len(result) == 1


def test_trim_evidence_leaves_short_text_unchanged():
    validator = Validator()
    text = "short evidence"
    assert validator.trim_evidence(text) == text


def test_trim_evidence_truncates_long_text_with_ellipsis():
    validator = Validator()
    text = "a" * 400
    trimmed = validator.trim_evidence(text)

    assert trimmed == "a" * 300 + "..."
    assert len(trimmed) == 303


def test_trim_evidence_boundary_exactly_300_chars_unchanged():
    validator = Validator()
    text = "a" * 300
    assert validator.trim_evidence(text) == text


def test_dedup_key_ignores_query_string_differences():
    validator = Validator()
    findings = [
        {"type": "xss", "endpoint": "http://a/page?x=1", "payload": "<x>"},
        {"type": "xss", "endpoint": "http://a/page?x=2", "payload": "<x>"},
    ]

    result = validator.deduplicate(findings)

    assert len(result) == 1


def test_dedup_key_prefers_normalized_type_over_type():
    validator = Validator()
    findings = [
        {"normalized_type": "SQLI", "type": "sql injection", "endpoint": "http://a/", "payload": "p"},
        {"type": "sqli", "endpoint": "http://a/", "payload": "p"},
    ]

    result = validator.deduplicate(findings)

    assert len(result) == 1


def test_revalidate_sets_reproduced_true_and_bumps_confidence_when_evidence_matches():
    validator = Validator()
    finding = {
        "endpoint": "http://a/",
        "evidence": "reflected-marker-xyz",
        "confidence": 0.7,
    }
    utils = _FakeUtils(response_text="...reflected-marker-xyz...")

    result = validator.revalidate(finding, utils)

    assert result["reproduced"] is True
    assert result["confidence"] == pytest.approx(0.8)


def test_revalidate_caps_confidence_at_one():
    validator = Validator()
    finding = {"endpoint": "http://a/", "evidence": "marker", "confidence": 0.95}
    utils = _FakeUtils(response_text="marker present")

    result = validator.revalidate(finding, utils)

    assert result["confidence"] == 1.0


def test_revalidate_sets_reproduced_false_when_evidence_no_longer_present():
    validator = Validator()
    finding = {"endpoint": "http://a/", "evidence": "marker", "confidence": 0.7}
    utils = _FakeUtils(response_text="completely different content")

    result = validator.revalidate(finding, utils)

    assert result["reproduced"] is False
    assert result["confidence"] == 0.7


def test_revalidate_sets_reproduced_false_when_request_fails():
    validator = Validator()
    finding = {"endpoint": "http://a/", "evidence": "marker", "confidence": 0.7}
    utils = _FakeUtils(response_text=None)

    result = validator.revalidate(finding, utils)

    assert result["reproduced"] is False


def test_revalidate_sets_reproduced_false_when_endpoint_or_evidence_missing():
    validator = Validator()
    utils = _FakeUtils(response_text="anything")

    assert validator.revalidate({"evidence": "x"}, utils)["reproduced"] is False
    assert validator.revalidate({"endpoint": "http://a/"}, utils)["reproduced"] is False
