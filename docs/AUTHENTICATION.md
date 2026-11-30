# Authenticated Scanning

`core/auth_session.py`'s `AuthSession` adds a configurable login flow, a
static bearer token, and session persistence on top of the `requests.Session`
already held by `Utils` — none of it bypasses `Utils.http_request()`'s
scope/SSRF chokepoint.

## Login flow

Copy `config/auth.yaml` and fill in real lab/test credentials (never commit
them):

```yaml
enabled: false
login_url: "http://127.0.0.1:5000/login"
method: "POST"
username_field: "username"
password_field: "password"
username: "alice"
password: "secret"
success_indicator: "Login submitted"
extra_fields: {}

secondary:
  enabled: false
  username: "bob"
  password: "secret"
```

Run with:

```bash
python3 main.py --headless --authorize \
  --targets http://127.0.0.1:5000/ \
  --auth-config config/auth.yaml \
  --modules all
```

What happens (`main.py`):

1. The `login_url` is added to the authorization candidate list, so it's
   subject to the same `config/scope.txt`/`--authorize` check as every scan
   target — an authenticated scan still can't silently log into an
   unauthorized host.
2. `AuthSession.login(auth_cfg)` sends the configured method/fields through
   `Utils.http_request()`. It raises `AuthSessionError` (printed, non-fatal
   to the run) if the request fails, returns >= 400, or the response body
   doesn't contain `success_indicator` — login fails closed, it never
   silently proceeds unauthenticated.
3. On success, the resulting cookies live in the shared
   `requests.Session`/`Utils._session`, so every later recon/crawl/module
   request carries them automatically.

`success_indicator` is required for a reason: without a positive check, a
login endpoint that returns 200 with an error page would look identical to a
successful login.

## Bearer token

```bash
python3 main.py --headless --authorize \
  --targets https://api.example.test/ \
  --bearer-token "$MY_TEST_TOKEN" \
  --scan-profile api
```

Sets `Utils.auth_enabled = True` and `Utils.auth_header = "Bearer <token>"`;
every request through `Utils.http_request()` attaches an `Authorization`
header.

## Session persistence

```bash
--session-file sessions/alice.json
```

- If the file exists, its cookies and/or bearer header are loaded before
  scanning starts (`AuthSession.load_session`).
- If `--auth-config` or `--bearer-token` was used, the resulting
  cookies/header are saved back to the same file at the end of the run
  (`AuthSession.save_session`) — reusable across later runs without
  re-authenticating.

The file is plain JSON (`{"cookies": [...], "auth_header": "..."}`) — treat it
like a credential and don't commit it.

## Second identity for cross-tenant authorization checks

`config/auth.yaml`'s `secondary` block is read by configuration, but **no
module currently consumes it** — `modules/idor.py` runs its existing
single-session, sequential-ID heuristic regardless of whether a secondary
identity is configured. A dual-session cross-tenant BOLA replay (confirming
that user B's session can/can't read user A's object) was scoped for this
project and is explicitly **not implemented**; see
[ROADMAP.md](ROADMAP.md).

## Testing

`tests/test_auth_session.py` exercises the login flow and session
save/load round-trip against `labapp`'s `/login` → `/account` routes
(`labapp/app.py`'s `/account` route is the one route in the lab app with a
real session-based authorization check, added specifically to validate this
flow end-to-end).
