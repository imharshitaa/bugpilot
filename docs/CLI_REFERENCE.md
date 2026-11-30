# CLI Reference

BugPilot has two entry points: `bugpilot_cli.py` (the friendlier `bugpilot`
console script) and `main.py` (the full flag surface, used directly in
headless/CI mode). `scan`/`test`/`exploit` are thin wrappers: they build a
`main.py --headless ...` command line and `subprocess.call` it.

## `bugpilot` subcommands

```bash
bugpilot scan <url> [--authorize] [-export [path]] [main.py flags...]
bugpilot test <url> [--authorize] [-export [path]] [main.py flags...]
bugpilot exploit <url> [--authorize] [-export [path]] [main.py flags...]
bugpilot expoit <url>    # alias for exploit
bugpilot crawl <url> [-authorize] [-export [path]]
bugpilot recon <url> [-authorize] [-export [path]]
bugpilot list-modules
bugpilot info
```

- `scan`/`test`/`exploit` accept a bare target URL followed by any extra
  `main.py` flag (e.g. `--openapi`, `--auth-config`, `--formats`) — everything
  after the URL is forwarded verbatim except `-export`/`--export`, which
  `bugpilot_cli.py` intercepts to additionally copy `findings.json` from the
  run directory to an explicit path.
- `crawl`/`recon` run in-process (no subprocess) via `core/crawler.py`/
  `core/recon.py` directly, and print their own JSON on request.
- `list-modules` forwards to `main.py --list-modules`.

### What `test`/`exploit` forward that `scan` doesn't

From `bugpilot_cli.py`'s `_test_like_command`:

| Command | Forwarded flags beyond `scan`'s |
|---|---|
| `test` | `--validate-findings none --revalidate` |
| `exploit` | `--validate-findings all --revalidate` |

`--revalidate` re-sends every finding once more (`core/validator.py`'s
`revalidate()`) and records whether it still reproduces; `exploit` additionally
runs confirmed findings through `core/lab_validator.py` (see
[LAB_GUIDE.md](LAB_GUIDE.md)).

## `main.py` flags

```bash
python3 main.py --headless \
  --targets http://127.0.0.1:5000/ \
  --authorize \
  --modules all \
  --formats markdown,json,sarif \
  --fail-on-findings
```

| Flag | Default | Purpose |
|---|---|---|
| `--headless` | off | Non-interactive mode for CI/scripting. |
| `--authorize` | off | Confirm authorization for out-of-scope targets (required in `--headless` mode). |
| `--target-type` | `web_app` | Free-text label stored in the report context. |
| `--targets` | `""` | Comma-separated target URLs. Falls back to `config/scope.txt` if empty. |
| `--modules` | `all` | Comma-separated module names, or `all`. |
| `--scan-profile` | `full` | `full`\|`web`\|`api` — a named module subset from `config/scan_profiles.yaml`, applied only when `--modules` is left at `all`. |
| `--lab-environment` | `local-lab` | Name or URL used for `--validate-findings` lab replay. |
| `--formats` | `markdown,json` | `markdown`,`json`,`sarif` (comma-separated). |
| `--validate-findings` | `none` | `none`\|`all`\|comma-separated finding numbers (1-indexed) to replay via `core/lab_validator.py`. |
| `--revalidate` | off | Re-send each finding once more and set `reproduced: true/false`. |
| `--baseline-findings` | `""` | Path to a prior `findings.json` for differential comparison. |
| `--fail-on-new-findings` | off | Exit 2 if the diff against `--baseline-findings` shows any new critical/high finding. |
| `--replay-session` | `""` | Path to a prior `context.json` to replay the same target/module selection. |
| `--lab-auto-docker` | off | Attempt lab validation via an ephemeral `curlimages/curl` Docker container, falling back to a normal HTTP request if Docker isn't available. |
| `--fail-on-findings` | off | Exit 2 in headless mode if any finding (of any severity) was detected. |
| `--auth-config` | `""` | Path to a YAML file (see `config/auth.yaml`) describing a login flow to run before scanning. |
| `--bearer-token` | `""` | Static bearer token attached to every scanner request. |
| `--session-file` | `""` | Path to load an existing session (cookies + bearer token) from, and/or save the resulting session to. |
| `--openapi` | `""` | Path to an OpenAPI/Swagger spec; its operations are added to the discovered endpoint set. |
| `--list-modules` | off | Print every module/plugin's enabled state and description, then exit 0. |

### Exit codes

`main()` returns a plain int (not `sys.exit`):

- `0` — clean run.
- `2` — no targets resolved, authorization failed, `--fail-on-findings` was
  set and findings were detected, or `--fail-on-new-findings` was set and the
  baseline diff shows a new critical/high finding.

## `recon`/`crawl` direct flags

```bash
bugpilot recon http://127.0.0.1:5000 -authorize
bugpilot crawl http://127.0.0.1:5000 -authorize -export reports/crawl.json
```

Both accept `-authorize`/`--authorize` and an optional `-export [path]`.
