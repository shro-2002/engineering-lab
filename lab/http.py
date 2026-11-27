"""Minimal HTTP client with retry, backoff and rate-limit handling (stdlib only)."""

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
DEFAULT_TIMEOUT_S = 20
DEFAULT_RETRIES = 3
BACKOFF_BASE_S = 2.0
MAX_RATE_LIMIT_WAIT_S = 60
USER_AGENT = "engineering-lab/1.0 (+https://github.com/shro-2002/engineering-lab)"


class HttpError(Exception):
    """Raised when a request fails after all retries (network error or retryable status)."""

    def __init__(self, message, *, url, status=None):
        super().__init__(message)
        self.url = url
        self.status = status


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    headers: dict = field(default_factory=dict)

    def json(self):
        return json.loads(self.body or b"null")


def _retry_delay(attempt, headers):
    """Seconds to wait before the next attempt: honour Retry-After / rate-limit reset, else backoff."""
    retry_after = headers.get("retry-after")
    if retry_after and retry_after.isdigit():
        return min(int(retry_after), MAX_RATE_LIMIT_WAIT_S)
    if headers.get("x-ratelimit-remaining") == "0" and headers.get("x-ratelimit-reset", "").isdigit():
        wait = int(headers["x-ratelimit-reset"]) - int(time.time()) + 1
        return max(0, min(wait, MAX_RATE_LIMIT_WAIT_S))
    return BACKOFF_BASE_S * (2**attempt)


def _is_rate_limited(status, headers):
    return status == 403 and headers.get("x-ratelimit-remaining") == "0"


def request(method, url, *, headers=None, data=None, timeout=DEFAULT_TIMEOUT_S, retries=DEFAULT_RETRIES,
            opener=urllib.request.urlopen, sleep=time.sleep, max_bytes=None):
    """Perform an HTTP request. Returns Response for any non-retryable status (caller inspects it).

    Retries network errors, 429, 5xx and primary rate-limit 403s with exponential backoff.
    Raises HttpError once retries are exhausted.
    """
    body = json.dumps(data).encode() if data is not None else None
    merged = {"User-Agent": USER_AGENT, **(headers or {})}
    if body is not None:
        merged.setdefault("Content-Type", "application/json")
    last_error = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, headers=merged, method=method)
        try:
            with opener(req, timeout=timeout) as resp:
                payload = resp.read(max_bytes) if max_bytes else resp.read()
                return Response(resp.status, payload, {k.lower(): v for k, v in resp.headers.items()})
        except urllib.error.HTTPError as err:
            resp_headers = {k.lower(): v for k, v in (err.headers or {}).items()}
            if err.code not in RETRY_STATUSES and not _is_rate_limited(err.code, resp_headers):
                return Response(err.code, err.read() or b"", resp_headers)
            last_error = HttpError(f"{method} {url} -> HTTP {err.code}", url=url, status=err.code)
            delay = _retry_delay(attempt, resp_headers)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as err:
            last_error = HttpError(f"{method} {url} -> {err}", url=url)
            delay = _retry_delay(attempt, {})
        if attempt < retries:
            sleep(delay)
    raise last_error
