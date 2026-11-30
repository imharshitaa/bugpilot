"""Tests for core/openapi_importer.py: OpenAPI/Swagger spec parsing."""

import pytest

from core.openapi_importer import import_endpoints


def test_import_endpoints_from_bundled_sample_spec():
    endpoints = import_endpoints("sample/openapi_sample.json")

    urls = {ep.url for ep in endpoints}
    assert "https://api.example.test/v1/users" in urls
    assert "https://api.example.test/v1/users/{id}" in urls

    methods = {(ep.url, ep.method) for ep in endpoints}
    assert ("https://api.example.test/v1/users", "GET") in methods
    assert ("https://api.example.test/v1/users", "POST") in methods
    assert ("https://api.example.test/v1/users/{id}", "DELETE") in methods


def test_import_endpoints_captures_query_parameter_names():
    endpoints = import_endpoints("sample/openapi_sample.json")
    users_get = next(ep for ep in endpoints if ep.url.endswith("/users") and ep.method == "GET")
    assert "page" in (users_get.params or {})


def test_import_endpoints_respects_base_url_override():
    endpoints = import_endpoints("sample/openapi_sample.json", base_url_override="http://127.0.0.1:5000")
    assert all(ep.url.startswith("http://127.0.0.1:5000") for ep in endpoints)


def test_import_endpoints_raises_for_missing_file():
    with pytest.raises(FileNotFoundError):
        import_endpoints("sample/does_not_exist.json")


def test_import_endpoints_raises_for_spec_without_paths(tmp_path):
    spec_path = tmp_path / "bad.json"
    spec_path.write_text('{"openapi": "3.0.0"}')
    with pytest.raises(ValueError):
        import_endpoints(str(spec_path))
