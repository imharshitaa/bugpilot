"""Tests for core/auth_session.py: configurable login flow, bearer token,
and session file persistence."""

import json

import pytest

from core.auth_session import AuthSession, AuthSessionError
from core.utils import Utils


def _utils_for():
    utils = Utils()
    utils.retry_sleep_seconds = 0
    utils.set_authorized_hosts({"127.0.0.1"})
    return utils


def test_login_flow_succeeds_and_persists_session_cookie(labapp_server):
    utils = _utils_for()
    session = AuthSession(utils)

    response = session.login({
        "login_url": labapp_server + "/login",
        "method": "POST",
        "username_field": "username",
        "password_field": "password",
        "username": "alice",
        "password": "secret",
        "success_indicator": "Login submitted",
    })

    assert response.status_code == 200

    account_resp = utils.http_request(labapp_server + "/account")
    assert account_resp.status_code == 200
    assert "alice" in account_resp.text


def test_login_flow_raises_when_success_indicator_missing(labapp_server):
    utils = _utils_for()
    session = AuthSession(utils)

    with pytest.raises(AuthSessionError):
        session.login({
            "login_url": labapp_server + "/login",
            "username": "alice",
            "password": "secret",
            "success_indicator": "this text never appears in the response",
        })


def test_login_flow_raises_when_login_url_missing():
    utils = _utils_for()
    session = AuthSession(utils)

    with pytest.raises(AuthSessionError):
        session.login({"username": "alice", "password": "secret"})


def test_bearer_token_sets_authorization_header():
    utils = _utils_for()
    session = AuthSession(utils)

    session.set_bearer_token("abc123")

    assert utils.auth_enabled is True
    assert utils.auth_header == "Bearer abc123"


def test_session_save_and_load_round_trip_restores_authenticated_access(tmp_path, labapp_server):
    utils = _utils_for()
    session = AuthSession(utils)
    session.login({
        "login_url": labapp_server + "/login",
        "username": "bob",
        "password": "secret",
        "success_indicator": "Login submitted",
    })

    session_path = tmp_path / "session.json"
    session.save_session(str(session_path))

    saved = json.loads(session_path.read_text())
    assert saved["cookies"]

    fresh_utils = _utils_for()
    fresh_session = AuthSession(fresh_utils)
    fresh_session.load_session(str(session_path))

    account_resp = fresh_utils.http_request(labapp_server + "/account")
    assert account_resp.status_code == 200
    assert "bob" in account_resp.text


def test_load_session_raises_for_missing_file(tmp_path):
    utils = _utils_for()
    session = AuthSession(utils)

    with pytest.raises(AuthSessionError):
        session.load_session(str(tmp_path / "does-not-exist.json"))
