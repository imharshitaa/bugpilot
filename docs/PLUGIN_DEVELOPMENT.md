# Plugin Development

BugPilot's detection modules are not hardcoded — `core/plugin_manager.py`
loads them by name from config, and that same loading path works for a
Python file that lives entirely outside the `modules/` package.

## The module contract

Any plugin, builtin or external, must expose:

```python
def run(endpoints, utils, payload_rules):
    """
    endpoints:     list[Endpoint] — discovered targets for this scan
    utils:         Utils instance — use utils.http_request(...) for any
                   outbound request so scope/SSRF enforcement applies
    payload_rules: dict loaded from config/payload_rules.yaml

    returns: list[dict] — each dict is a finding with at minimum
             type, severity, confidence, endpoint, method, evidence
    """
    findings = []
    # ... inspect endpoints, send requests via utils.http_request ...
    return findings
```

`utils.http_request()` is the only sanctioned way to make a network call
from a plugin — it's the same scope/SSRF-guarded path every builtin module
uses. A plugin that uses `requests` directly bypasses that protection and
should not do so.

## Two ways to register a plugin

1. **Builtin-style** (`config/modules.yaml`): a module living in `modules/`,
   loaded via `importlib` by module name. This is how all 19 shipped
   detectors are registered.
2. **External file** (`config/plugins.yaml`): a plugin living anywhere on
   disk, loaded via `importlib.util` from an explicit `python_file` path —
   no need to live inside the installed package.

```yaml
# config/plugins.yaml
plugins:
  - name: custom_header_check
    enabled: false
    python_file: plugins/examples/custom_header_check.py
```

`enabled: false` is the shipped default for the example plugin — flip it to
`true` (or add your own entry) to have `core/plugin_manager.py` load and run
it alongside the builtin modules on the next scan.

## Worked example

`plugins/examples/custom_header_check.py` is a real, runnable external
plugin (disabled by default) demonstrating the pattern end-to-end: it
inspects response headers already captured for each endpoint and flags a
custom condition, following the same finding-dict shape as any builtin
module. Use it as a starting template.

## Discovering what's loadable

```bash
python3 main.py --list-modules
```

Lists every module from `config/modules.yaml` plus every plugin from
`config/plugins.yaml` (enabled or not), so you can confirm your new plugin
is visible to the loader before running a full scan with
`--modules custom_header_check` (or `all`, once enabled).

## Testing your plugin

There's no special test harness required — treat it like any other module:
point `--targets` at `labapp` (see [LAB_GUIDE.md](LAB_GUIDE.md)), run with
`--modules your_plugin_name`, and inspect `findings.json`. `PluginManager`
itself (both loading paths) is covered by `tests/test_plugin_manager.py`.
