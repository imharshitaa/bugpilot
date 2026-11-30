"""Configurable authenticated-scanning session.

Performs a login request through the existing Utils.http_request chokepoint
(so scope/SSRF validation still applies to the login URL) and keeps the
resulting cookies in Utils._session for the rest of the run. Also supports a
static bearer token and saving/loading a session (cookies + bearer token) to
a JSON file for reuse across runs.
"""

import json
import os


class AuthSessionError(Exception):
    """Raised when a configured login flow fails."""


class AuthSession:
    def __init__(self, utils):
        self.utils = utils

    def login(self, config):
        login_url = config.get("login_url")
        if not login_url:
            raise AuthSessionError("auth config is missing required 'login_url'")

        method = str(config.get("method", "POST")).upper()
        fields = dict(config.get("extra_fields") or {})
        username_field = config.get("username_field", "username")
        password_field = config.get("password_field", "password")
        if config.get("username") is not None:
            fields[username_field] = config["username"]
        if config.get("password") is not None:
            fields[password_field] = config["password"]

        payload = fields if method == "POST" else None
        request_url = login_url if method == "POST" else self.utils.add_query_params(login_url, fields)

        response = self.utils.http_request(request_url, method=method, payload=payload)
        if response is None:
            raise AuthSessionError(f"Login request to {login_url} failed or was blocked")
        if response.status_code >= 400:
            raise AuthSessionError(f"Login request to {login_url} returned status {response.status_code}")

        success_indicator = config.get("success_indicator")
        if success_indicator and success_indicator not in response.text:
            raise AuthSessionError(
                f"Login response from {login_url} did not contain expected success indicator"
            )

        return response

    def set_bearer_token(self, token):
        self.utils.auth_enabled = True
        self.utils.auth_header = f"Bearer {token}"

    def save_session(self, path):
        cookies = [
            {"name": c.name, "value": c.value, "domain": c.domain, "path": c.path}
            for c in self.utils._session.cookies
        ]
        payload = {
            "cookies": cookies,
            "auth_header": self.utils.auth_header if self.utils.auth_enabled else None,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    def load_session(self, path):
        if not os.path.exists(path):
            raise AuthSessionError(f"Session file not found: {path}")
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)

        for cookie in payload.get("cookies") or []:
            self.utils._session.cookies.set(
                cookie.get("name"),
                cookie.get("value"),
                domain=cookie.get("domain", ""),
                path=cookie.get("path", "/"),
            )

        if payload.get("auth_header"):
            self.utils.auth_enabled = True
            self.utils.auth_header = payload["auth_header"]

        return payload
