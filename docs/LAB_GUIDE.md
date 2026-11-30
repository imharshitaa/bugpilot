# Local Vulnerable Lab

`labapp/` is a small, intentionally-vulnerable Flask app bundled so you can
exercise BugPilot's modules — and your own plugins — against known-vulnerable
and known-safe routes without touching a third-party target.

## Running it

```bash
pip install -e .[test]
python3 labapp/app.py
# serves on http://127.0.0.1:5000
```

## What's in it

The app deliberately mixes vulnerable routes (reflected XSS, SQL-error-prone
query params, missing security headers, open redirect, etc. — one per
detection module family) with two routes added specifically to exercise the
newer authenticated/authorization features:

- **`/login` → `/account`**: a real session-cookie-based login flow.
  `/login` accepts the credentials from `config/auth.yaml` and sets a session
  cookie on success; `/account` requires that cookie and is the route
  `tests/test_auth_session.py` and [AUTHENTICATION.md](AUTHENTICATION.md)'s
  walkthrough both target end-to-end.
- **`/admin`**: an unauthenticated-but-privileged-looking route, used as bait
  for `modules/bfla.py` (see [DETECTION_MODULES.md](DETECTION_MODULES.md) and
  [API_TESTING.md](API_TESTING.md)).

## Running a scan against it

```bash
python3 main.py --headless --authorize \
  --targets http://127.0.0.1:5000/ \
  --modules all
```

`127.0.0.1`/`5000` is allowed here specifically because `--authorize`
authorizes it for this run and `core/ssrf_guard.py`'s
`allow_private_for_authorized` lets an authorized private address through —
see [SCOPE_AND_AUTHORIZATION.md](SCOPE_AND_AUTHORIZATION.md) and
[SSRF_PROTECTION.md](SSRF_PROTECTION.md).

## `--lab-auto-docker` and `--validate-findings`

`core/lab_validator.py` can replay a finding against an isolated instance of
the same vulnerable app to double-check reproducibility before reporting it
as validated (`--validate-findings all|none|<types>`). Each vulnerability
type has its own `_check_result` logic (e.g. confirming a reflected-XSS
marker actually appears unescaped, confirming a SQLi payload actually changes
query behavior) rather than a single generic check.

`--lab-auto-docker` will spin up a disposable containerized copy of
`labapp/` automatically (requires a local Docker daemon) instead of you
running `python3 labapp/app.py` yourself beforehand. This path is **not**
exercised by CI (no Docker daemon is assumed to be available there) — CI
runs tests against the directly-invoked Flask app instead. If Docker isn't
installed locally, skip `--lab-auto-docker` and start `labapp/app.py`
manually as shown above.

## Relationship to `scan` / `test` / `exploit`

`exploit` (and, in CI, several lab-integration tests) wires
`--validate-findings all` on top of `test`'s `--revalidate` — see
[CLI_REFERENCE.md](CLI_REFERENCE.md). Both stages ultimately rely on
`labapp/` (or another lab target you point `--lab-environment` at) being
reachable; they do not perform real exploitation against production
infrastructure, and are not intended to.
