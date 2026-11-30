"""Tests for modules/bfla.py: Broken Function-Level Authorization probing."""

import yaml

from models.endpoint_class import Endpoint
from modules import bfla


def _payload_rules():
    with open("config/payload_rules.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _authorized_utils():
    from core.utils import Utils

    utils = Utils()
    utils.retry_sleep_seconds = 0
    utils.set_authorized_hosts({"127.0.0.1"})
    return utils


def test_bfla_flags_accessible_privileged_path_on_labapp(labapp_server):
    utils = _authorized_utils()
    endpoints = [Endpoint(url=labapp_server + "/")]

    findings = bfla.run(endpoints, utils, _payload_rules())

    assert any(f["endpoint"].endswith("/admin") for f in findings)
    flagged = next(f for f in findings if f["endpoint"].endswith("/admin"))
    assert flagged["confidence"] < 0.6
    assert flagged["cwe"] == "CWE-862"


def test_bfla_skips_paths_that_404_with_error_indicators(labapp_server):
    utils = _authorized_utils()
    endpoints = [Endpoint(url=labapp_server + "/")]

    findings = bfla.run(endpoints, utils, _payload_rules())

    assert not any(f["endpoint"].endswith("/internal") for f in findings)


def test_host_root_strips_path_and_query():
    assert bfla._host_root("http://a.test:8080/item?id=1") == "http://a.test:8080"
