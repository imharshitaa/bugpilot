# SSRF Protection

`core/ssrf_guard.py` is unchanged by this round of work. Every new
network-capable feature — `AuthSession` login, OpenAPI-sourced endpoint
scanning, BFLA probing — goes through the same `Utils.http_request()`
chokepoint this guard already protects, so none of them needed (or got) their
own SSRF logic.

## What it checks

`validate_url(url, authorized_hosts, allow_private_for_authorized=True)`:

1. Parses the URL and resolves its hostname to IP address(es).
2. `_is_unsafe_ip(ip)` flags loopback, link-local, private (RFC 1918),
   multicast, reserved, and well-known cloud-metadata addresses
   (`169.254.169.254` and friends).
3. `is_unsafe_host(hostname)` additionally flags raw-IP hostnames and a small
   denylist of metadata-service hostnames.
4. If the resolved address is unsafe:
   - Blocked outright if `allow_private_for_authorized=False`, or the host
     isn't in `authorized_hosts`.
   - Allowed only if the host **is** in `authorized_hosts` *and*
     `allow_private_for_authorized=True` — this is what makes
     `bugpilot scan http://127.0.0.1:5000 --authorize` work against the
     bundled lab app without opening up SSRF checks generally.

Any URL failing validation raises before a socket is opened — `requests`
never sees it.

## Redirect handling

`Utils._send_with_redirects()` in `core/utils.py` does **not** let the
underlying HTTP library follow redirects on its own. Each hop:

1. Is extracted from `Location`.
2. Is re-validated through `validate_url()` exactly like the original
   request.
3. Only then is the next request issued.

This closes the classic SSRF bypass where an attacker-controlled redirect on
an authorized host points to `http://169.254.169.254/` or an internal
service — the guard sees every hop, not just the first.

## Interaction with new features

- **`AuthSession.login`**: the login POST goes through
  `Utils.http_request()`, so a malicious or misconfigured `login_url`
  pointing at an internal address is still blocked unless that address's
  host is both authorized and allowed private access.
- **OpenAPI import**: `core/openapi_importer.py` makes zero network calls —
  it only parses a local file — but every `Endpoint` it produces is still
  validated at request time when the scanner actually visits it, same as a
  crawled or recon'd endpoint.
- **`bfla`**: probed privileged paths are built from the *already-discovered*
  endpoint hosts, so they inherit the same validated host set; no new host
  is ever introduced by the module itself.

## Testing

`tests/test_ssrf_guard.py` covers private-IP blocking, metadata-address
blocking, the authorized-private-IP allowance, and multi-hop redirect
re-validation. These were not modified in this round — re-run them after any
future change near `Utils.http_request()` to confirm the guard still sees
every outbound call, including ones made by new features.
