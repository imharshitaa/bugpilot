"""Tests for core/vuln_intel.py: static CWE/CVSS reference data and the
banner->known-CVE snapshot match."""

from core.vuln_intel import cwe_name, cvss_reference, match_banner_cves


def test_cwe_name_known_id():
    assert cwe_name("CWE-79") == "Improper Neutralization of Input During Web Page Generation (XSS)"


def test_cwe_name_unknown_id_returns_empty_string():
    assert cwe_name("CWE-99999") == ""


def test_cvss_reference_known_type_has_vector_and_score():
    ref = cvss_reference("sqli")
    assert ref["base_score"] == 9.8
    assert ref["vector"].startswith("CVSS:3.1/")


def test_cvss_reference_unknown_type_returns_none():
    assert cvss_reference("not_a_real_type") is None


def test_match_banner_cves_matches_known_apache_version():
    matches = match_banner_cves(server_banner="Apache/2.4.49 (Unix)")
    assert matches
    assert matches[0]["cve"] == "CVE-2021-41773"


def test_match_banner_cves_no_match_returns_empty_list():
    assert match_banner_cves(server_banner="Caddy/2.7") == []


def test_match_banner_cves_no_banner_returns_empty_list():
    assert match_banner_cves(server_banner=None, powered_by_banner=None) == []
