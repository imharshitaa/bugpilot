"""Imports endpoints from an OpenAPI 3.x or Swagger 2.0 spec file (JSON or
YAML) as a discovery source alongside/instead of Crawler. Pure parsing --
makes no network requests itself.
"""

import json
import os

import yaml

from models.endpoint_class import Endpoint

_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _load_spec(path):
    if not os.path.exists(path):
        raise FileNotFoundError(f"OpenAPI spec not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    try:
        if path.lower().endswith((".yaml", ".yml")):
            return yaml.safe_load(text)
        return json.loads(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not parse OpenAPI spec {path}: {exc}") from exc


def _base_url(spec, override=None):
    if override:
        return override.rstrip("/")

    servers = spec.get("servers")
    if servers and isinstance(servers, list) and servers[0].get("url"):
        return servers[0]["url"].rstrip("/")

    host = spec.get("host")
    if host:
        scheme = (spec.get("schemes") or ["https"])[0]
        base_path = spec.get("basePath", "")
        return f"{scheme}://{host}{base_path}".rstrip("/")

    raise ValueError(
        "OpenAPI spec has no 'servers' (v3) or 'host'/'schemes' (v2) -- "
        "pass base_url_override explicitly"
    )


def _param_names(operation, path_item):
    names = []
    for param in (path_item.get("parameters") or []) + (operation.get("parameters") or []):
        if isinstance(param, dict) and param.get("name"):
            names.append(param["name"])
    return names


def import_endpoints(path, base_url_override=None):
    spec = _load_spec(path)
    if not spec or "paths" not in spec:
        raise ValueError(f"OpenAPI spec {path} has no 'paths' section")

    base = _base_url(spec, base_url_override)
    endpoints = []

    for route, path_item in spec["paths"].items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            url = base + route
            params = {name: "" for name in _param_names(operation, path_item)}
            endpoints.append(Endpoint(url=url, method=method.upper(), params=params or None))

    return endpoints
