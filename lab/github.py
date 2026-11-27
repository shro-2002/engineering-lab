"""Thin GitHub REST API wrapper over lab.http."""

import urllib.parse

from lab.http import Response, request

API_ROOT = "https://api.github.com"
API_VERSION = "2022-11-28"


class GitHubError(Exception):
    """Unexpected GitHub API response (not 2xx and not an expected 404)."""

    def __init__(self, message: str, *, status: int):
        super().__init__(message)
        self.status = status


class GitHub:
    def __init__(self, token: str | None, *, api_root: str = API_ROOT, http=request):
        self._token = token
        self._api_root = api_root
        self._http = http

    def _headers(self, accept: str) -> dict:
        headers = {"Accept": accept, "X-GitHub-Api-Version": API_VERSION}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def call(self, method: str, path: str, *, params: dict | None = None, data: dict | None = None,
             accept: str = "application/vnd.github+json") -> Response:
        url = f"{self._api_root}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        return self._http(method, url, headers=self._headers(accept), data=data)

    def get(self, path: str, params: dict | None = None):
        """GET JSON. Returns None on 404; raises GitHubError on any other non-2xx."""
        resp = self.call("GET", path, params=params)
        if resp.status == 404:
            return None
        _ensure_ok(resp, f"GET {path}")
        return resp.json()

    def get_raw(self, path: str) -> bytes | None:
        resp = self.call("GET", path, accept="application/vnd.github.raw+json")
        if resp.status == 404:
            return None
        _ensure_ok(resp, f"GET raw {path}")
        return resp.body

    def write(self, method: str, path: str, data: dict):
        resp = self.call(method, path, data=data)
        _ensure_ok(resp, f"{method} {path}")
        return resp.json()


def _ensure_ok(resp: Response, label: str) -> None:
    if not 200 <= resp.status < 300:
        snippet = resp.body[:200].decode("utf-8", "replace")
        raise GitHubError(f"{label} -> HTTP {resp.status}: {snippet}", status=resp.status)
