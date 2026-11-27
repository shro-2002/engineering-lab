"""Test doubles at the HTTP / GitHub boundary."""

import json

from lab.github import GitHubError
from lab.http import Response


def json_response(data, status=200):
    return Response(status, json.dumps(data).encode(), {})


class FakeHttp:
    """Callable matching lab.http.request. Routes by (METHOD, url prefix); records calls."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        for (m, prefix), handler in self.routes.items():
            if m == method and url.startswith(prefix):
                return handler(url, kwargs) if callable(handler) else handler
        return Response(404, b"", {})


class FakeGitHub:
    """Minimal stand-in for lab.github.GitHub keyed by path (query params ignored for routing)."""

    def __init__(self, gets=None, raws=None, errors=None):
        self.gets = gets or {}
        self.raws = raws or {}
        self.errors = errors or {}
        self.writes = []

    def get(self, path, params=None):
        if path in self.errors:
            raise GitHubError(f"GET {path} -> HTTP {self.errors[path]}", status=self.errors[path])
        value = self.gets.get(path)
        return value(params) if callable(value) else value

    def get_raw(self, path):
        return self.raws.get(path.split("?")[0])

    def write(self, method, path, data):
        self.writes.append((method, path, data))
        return {"html_url": f"https://github.com{path}/1"} if path.endswith("/pulls") else {}
