import io
import urllib.error

import pytest

from lab.http import HttpError, request


class FakeResp:
    def __init__(self, status=200, body=b"ok", headers=None):
        self.status, self._body, self.headers = status, body, headers or {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code, headers=None):
    return urllib.error.HTTPError("https://x", code, "err", headers or {}, io.BytesIO(b"boom"))


def scripted_opener(*outcomes):
    queue = list(outcomes)

    def opener(req, timeout):
        outcome = queue.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    return opener


def test_should_retry_server_error_then_succeed():
    sleeps = []
    resp = request("GET", "https://x", opener=scripted_opener(http_error(503), FakeResp()), sleep=sleeps.append)
    assert resp.status == 200 and resp.body == b"ok"
    assert sleeps == [2.0]


def test_should_return_non_retryable_status_without_retrying():
    resp = request("GET", "https://x", opener=scripted_opener(http_error(404)), sleep=lambda s: None)
    assert resp.status == 404 and resp.body == b"boom"


def test_should_raise_after_exhausting_retries_on_network_error():
    errors = [urllib.error.URLError("down")] * 3
    with pytest.raises(HttpError):
        request("GET", "https://x", retries=2, opener=scripted_opener(*errors), sleep=lambda s: None)


def test_should_honour_retry_after_header():
    sleeps = []
    request("GET", "https://x", opener=scripted_opener(http_error(429, {"Retry-After": "7"}), FakeResp()),
            sleep=sleeps.append)
    assert sleeps == [7]


def test_should_retry_primary_rate_limit_403():
    sleeps = []
    limited = http_error(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"})
    resp = request("GET", "https://x", opener=scripted_opener(limited, FakeResp()), sleep=sleeps.append)
    assert resp.status == 200 and sleeps == [0]


def test_should_send_json_body_with_content_type():
    seen = {}

    def opener(req, timeout):
        seen["body"], seen["ctype"] = req.data, req.get_header("Content-type")
        return FakeResp()
    request("POST", "https://x", data={"a": 1}, opener=opener)
    assert seen == {"body": b'{"a": 1}', "ctype": "application/json"}


def test_should_cap_response_body_when_max_bytes_given():
    class Endless(FakeResp):
        def read(self, n=-1):
            return b"x" * (n if n and n > 0 else 10_000_000)
    resp = request("GET", "https://x", opener=scripted_opener(Endless()), max_bytes=1000)
    assert len(resp.body) == 1000
