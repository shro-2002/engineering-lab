import pytest

from lab.github import GitHub, GitHubError
from tests.fakes import FakeHttp, json_response


def test_should_send_auth_and_version_headers_and_encode_params():
    http = FakeHttp({("GET", "https://api.github.com/repos/o/r"): json_response({"id": 1})})
    assert GitHub("tok", http=http).get("/repos/o/r", {"a": "b c"}) == {"id": 1}
    method, url, kwargs = http.calls[0]
    assert url == "https://api.github.com/repos/o/r?a=b+c"
    assert kwargs["headers"]["Authorization"] == "Bearer tok"
    assert kwargs["headers"]["X-GitHub-Api-Version"] == "2022-11-28"


def test_should_return_none_on_404():
    assert GitHub(None, http=FakeHttp()).get("/missing") is None
    assert GitHub(None, http=FakeHttp()).get_raw("/missing") is None


def test_should_raise_on_unexpected_status():
    http = FakeHttp({("GET", "https://api.github.com/x"): json_response({"message": "no"}, 500)})
    with pytest.raises(GitHubError) as err:
        GitHub(None, http=http).get("/x")
    assert err.value.status == 500


def test_should_omit_auth_header_without_token_and_request_raw():
    http = FakeHttp({("GET", "https://api.github.com/f"): json_response("x")})
    GitHub(None, http=http).get_raw("/f")
    headers = http.calls[0][2]["headers"]
    assert "Authorization" not in headers and headers["Accept"] == "application/vnd.github.raw+json"


def test_write_should_post_json_and_raise_on_error():
    http = FakeHttp({("POST", "https://api.github.com/ok"): json_response({"n": 1}, 201),
                     ("POST", "https://api.github.com/bad"): json_response({}, 422)})
    gh = GitHub("t", http=http)
    assert gh.write("POST", "/ok", {"a": 1}) == {"n": 1}
    with pytest.raises(GitHubError):
        gh.write("POST", "/bad", {})
