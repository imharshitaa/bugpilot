# Scope and Authorization

`core/scope.py` is the gate that decides whether BugPilot is allowed to send
*any* request to a given host. It was not modified by any feature added in
this round of work — authenticated scanning, OpenAPI import, and BFLA all
route their network-capable behavior through it unchanged.

## How it works

`authorize_targets(targets, *, scope_path="config/scope.txt", confirm=False, interactive=False)`:

1. Loads the allowlist from `config/scope.txt` (one host or URL per line,
   `#` comments ignored).
2. For each candidate host not already in that allowlist:
   - If `confirm=True` (headless `--authorize`), it's added to the
     authorized set.
   - Else if `interactive=True`, the operator is prompted
     `[?] '<host>' is not in config/scope.txt. Confirm you are authorized to
     test it (y/N):` — anything but `y`/`yes` raises `AuthorizationError`.
   - Else `AuthorizationError` is raised immediately.
3. Returns the full authorized hostname set.

`main.py` calls this **before** recon, crawling, OpenAPI import, login, or
any module runs — `AuthorizationError` aborts the process with exit code `2`
and zero network requests made for the rejected host.

## What's included in the authorization check

`main.py` builds the candidate list from:

- every `--targets` entry,
- the `--lab-environment` value, if it looks like an `http(s)://` URL,
- `--auth-config`'s `login_url`, if auth is enabled.

This means an authenticated scan's login endpoint and a `--validate-findings`
lab-replay target are both subject to the same scope check as the primary
scan targets — there's no side channel that skips authorization.

## Interactive vs. headless

- Interactive mode (no `--headless`): prompts per unauthorized host.
- Headless/CI mode: `--authorize` must be passed, or any out-of-scope host
  raises `AuthorizationError` and the run exits `2`. This is enforced in CI —
  `.github/workflows/ci.yml` passes `--authorize` against the
  already-in-`config/scope.txt`-style local `labapp` target.

## Relationship to the SSRF guard

Scope authorization and SSRF protection are two different questions answered
by two different modules:

- **Scope** (`core/scope.py`): *are you allowed to test this host at all?*
- **SSRF guard** (`core/ssrf_guard.py`): *does this specific request resolve
  to a private/internal address, and if so, is that address's host
  authorized?*

See [SSRF_PROTECTION.md](SSRF_PROTECTION.md) for the second half. Together
they're what lets `bugpilot scan http://127.0.0.1:5000 --authorize` work
against the local lab app while still blocking an unauthorized target's
redirect from pivoting to `127.0.0.1` or a cloud metadata address.
