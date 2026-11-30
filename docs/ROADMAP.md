# Roadmap / Known Limitations

This is an honest list of what BugPilot does **not** currently do, kept
up to date alongside feature work rather than left to go stale. If a
capability isn't listed here as missing, assume it's implemented as
described in the rest of `docs/`.

## Not implemented

- **Dual-session cross-tenant BOLA replay.** `config/auth.yaml` has a
  `secondary` identity block, and it is parsed, but **no module consumes
  it**. `modules/idor.py` runs its existing single-session, sequential-ID
  heuristic regardless of whether a second identity is configured. A real
  BOLA check — log in as user A and user B, mutate an object ID under A's
  session, confirm whether B's session can read/write objects that belong to
  A — was in scope for discussion but is not built. Building it would mean:
  `AuthSession` managing two concurrent logged-in sessions instead of one
  shared one, and `modules/idor.py` (or a new `modules/bola.py`) replaying
  the same mutated request under both and diffing the authorization outcome,
  not just the response body. See [AUTHENTICATION.md](AUTHENTICATION.md) and
  [API_TESTING.md](API_TESTING.md) for where this is disclosed in context.
- **Live CVE/EPSS/KEV lookups.** `core/vuln_intel.py`'s banner-to-CVE
  matching (`config/known_software_cves.yaml`) is a small, dated, manually
  curated snapshot — not a query against NVD, FIRST EPSS, or CISA KEV. This
  is a deliberate choice (no implicit outbound network calls to third-party
  intelligence services on every scan), not an oversight, but it means
  `cve_matches` data goes stale unless the YAML file is updated by hand. See
  [RISK_SCORING.md](RISK_SCORING.md).
- **`--lab-auto-docker` in CI.** The Docker-based lab auto-start path exists
  and works locally (requires a Docker daemon) but is not exercised by
  `.github/workflows/ci.yml`, which has no Docker daemon available. CI
  instead runs lab-integration tests against a directly-invoked
  `labapp/app.py`. See [LAB_GUIDE.md](LAB_GUIDE.md) and
  [TESTING.md](TESTING.md).
- **Reproduction-command auth headers.** `core/reporter.py`'s generated
  `curl` reproduction commands reconstruct method/URL/payload but do not
  embed cookies or bearer tokens from an `AuthSession`-authenticated run —
  you need to re-add `-H`/`-b` manually to replay an authenticated finding.
  See [REPORTING.md](REPORTING.md).
- **A distinct exploitation engine.** `exploit` is a staged
  detect → confirm-reproduction (`--revalidate`) → lab-validate
  (`--validate-findings all`) pipeline built from the same detection modules
  as `scan`/`test`, not a separate exploitation toolchain. This is
  intentional and documented as such in [CLI_REFERENCE.md](CLI_REFERENCE.md)
  — it is not a gap to be closed, just a naming expectation worth stating
  plainly.

## Possible future work (not started, not committed to)

- A `modules/bola.py` built on the dual-session capability above.
- An opt-in, explicitly-flagged live CVE lookup mode (e.g.
  `--live-cve-lookup`) that queries a real source and is clearly labeled as
  making outbound calls to a third party, as a strict opt-in alongside the
  existing static snapshot.
- Docker availability detection in CI to conditionally exercise
  `--lab-auto-docker`.

If you pick up one of these, update this file in the same change — don't let
the docs drift back out of sync with what the code actually does.
