import json
from datetime import datetime, timezone

import pytest

from lab.collect import check_deployment, collect_repo, deployment_url
from lab.guard import ScopeError
from lab.http import HttpError
from tests.fakes import FakeGitHub, FakeHttp, json_response

NOW = datetime(2026, 11, 27, tzinfo=timezone.utc)
PUBLIC_IP = "93.184.215.14"


def public_resolver(host, port, **kwargs):
    return [(2, 1, 6, "", (PUBLIC_IP, port))]


def no_sleep(seconds):
    return None


PROBE = {"resolver": public_resolver, "sleep": no_sleep}
BASE = "/repos/shro-2002/demo"
META = {"full_name": "shro-2002/demo", "name": "demo", "owner": {"login": "shro-2002", "type": "User"},
        "private": False, "visibility": "public", "fork": False, "default_branch": "main",
        "html_url": "https://github.com/shro-2002/demo", "pushed_at": "2026-11-20T00:00:00Z",
        "open_issues_count": 3, "homepage": "https://demo.example", "license": {"spdx_id": "MIT"},
        "language": "Python"}
TREE = {"tree": [{"type": "blob", "path": p} for p in (
    ".github/workflows/ci.yml", "tests/test_app.py", "requirements.txt", "web/package-lock.json",
    "web/node_modules/x/package-lock.json")]}


def github(**overrides):
    gets = {BASE: META, f"{BASE}/git/trees/main": TREE,
            f"{BASE}/community/profile": {"health_percentage": 57, "files": {"readme": {"url": "x"}}},
            f"{BASE}/pulls": [{"number": 1}],
            f"{BASE}/actions/runs": {"workflow_runs": [
                {"conclusion": "failure", "name": "CI", "html_url": "https://run/1"}]}}
    raws = {f"{BASE}/contents/requirements.txt": b"flask==2.0.0\n",
            f"{BASE}/contents/web/package-lock.json": json.dumps(
                {"packages": {"node_modules/next": {"version": "15.0.0"}}}).encode()}
    gets.update(overrides)
    return FakeGitHub(gets=gets, raws=raws)


def http():
    return FakeHttp({
        ("POST", "https://api.osv.dev"): json_response({"results": [{"vulns": [{"id": "GHSA-1"}]}, {}]}),
        ("GET", "https://api.codecov.io"): json_response({"totals": {"coverage": 81.5}}),
        ("GET", "https://demo.example"): json_response({}, status=200),
    })


def test_should_collect_all_sections_from_observed_data():
    r = collect_repo(github(), "shro-2002", "demo", now=NOW, **PROBE, http=http())
    assert r["errors"] == []
    assert r["health"]["open_prs"] == 1 and r["health"]["open_issues"] == 2
    assert r["health"]["has_tests"] and not r["health"]["has_dependabot"]
    assert r["health"]["days_since_push"] == 7 and r["health"]["license"] == "MIT"
    assert r["ci"] == {"has_workflows": True, "conclusion": "failure", "workflow": "CI", "run_url": "https://run/1"}
    assert r["coverage"] == {"source": "codecov", "percent": 81.5}
    assert r["vulnerabilities"]["manifests"] == ["requirements.txt", "web/package-lock.json"]
    assert r["vulnerabilities"]["count"] == 1 and r["vulnerabilities"]["scanned_packages"] == 2
    assert r["deployment"]["ok"] is True


def test_should_abort_on_out_of_scope_repo():
    gh = github(**{BASE: {**META, "fork": True}})
    with pytest.raises(ScopeError):
        collect_repo(gh, "shro-2002", "demo", now=NOW, **PROBE, http=http())


def test_should_record_errors_instead_of_failing_whole_repo():
    gh = github()
    gh.errors[f"{BASE}/community/profile"] = 500
    r = collect_repo(gh, "shro-2002", "demo", now=NOW, **PROBE, http=http())
    assert r["health"] is None
    assert r["errors"][0].startswith("health:")
    assert r["ci"]["conclusion"] == "failure"


def test_should_report_missing_repo_as_error():
    r = collect_repo(FakeGitHub(), "shro-2002", "gone", now=NOW, **PROBE, http=http())
    assert r == {"repo": "gone", "errors": ["repository not found or not visible"]}


def test_should_skip_ci_lookup_without_workflows():
    gh = github(**{f"{BASE}/git/trees/main": {"tree": []}})
    r = collect_repo(gh, "shro-2002", "demo", now=NOW, **PROBE, http=http())
    assert r["ci"]["has_workflows"] is False and r["vulnerabilities"]["scanned_packages"] == 0


@pytest.mark.parametrize("meta, override, expected", [
    ({"homepage": "https://a.dev"}, None, "https://a.dev"),
    ({"homepage": "http://insecure"}, None, None),
    ({"homepage": "", "has_pages": True, "owner": {"login": "Shro-2002"}, "name": "r"}, None,
     "https://shro-2002.github.io/r/"),
    ({"homepage": "https://a.dev"}, "https://b.dev", "https://b.dev"),
    ({}, None, None),
])
def test_should_resolve_deployment_url(meta, override, expected):
    assert deployment_url(meta, override) == expected


def test_should_mark_deployment_down_on_network_failure():
    def failing(*a, **k):
        raise HttpError("down", url="https://x", status=503)
    assert check_deployment("https://x", **PROBE, http=failing)["ok"] is False


def test_should_mark_deployment_down_on_server_error_status():
    result = check_deployment("https://x", **PROBE, http=lambda *a, **k: json_response({}, 404))
    assert result["ok"] is False and result["status"] == 404


def test_should_skip_deployment_check_without_url():
    assert check_deployment(None)["ok"] is None


def test_should_record_malformed_deployment_url_as_error():
    gh = github(**{BASE: {**META, "homepage": "https://bad host"}})
    def broken(method, url, **kw):
        if url.startswith("https://bad"):
            raise ValueError("URL can't contain control characters")
        return http()(method, url, **kw)
    r = collect_repo(gh, "shro-2002", "demo", now=NOW, **PROBE, http=broken)
    assert r["deployment"] is None and r["errors"][0].startswith("deployment:")


def test_deployment_majority_and_all_samples_recorded():
    responses = iter([json_response({}, 200), json_response({}, 503), json_response({}, 200)])
    ticks = iter(range(0, 100, 1))
    r = check_deployment("https://x", http=lambda *a, **k: next(responses), clock=lambda: next(ticks) / 10,
                         **PROBE)
    assert r["ok"] is True and r["status"] == 200 and len(r["samples"]) == 3
    assert [s["ok"] for s in r["samples"]] == [True, False, True]


def test_deployment_to_private_address_is_blocked_not_probed():
    calls = []
    r = check_deployment("https://internal.example", http=lambda *a, **k: calls.append(a),
                         resolver=lambda h, p, **k: [(2, 1, 6, "", ("169.254.169.254", p))], sleep=no_sleep)
    assert r["ok"] is None and r["error"].startswith("blocked") and calls == []


def test_vulnerability_severity_is_collected():
    routes = http().routes
    routes[("GET", "https://api.osv.dev/v1/vulns/")] = json_response(
        {"aliases": [], "database_specific": {"severity": "CRITICAL"}})
    from tests.fakes import FakeHttp
    r = collect_repo(github(), "shro-2002", "demo", now=NOW, **PROBE, http=FakeHttp(routes))
    assert r["vulnerabilities"]["advisories"] == 1
    assert r["vulnerabilities"]["by_severity"]["CRITICAL"] == 1


def test_blocked_redirect_is_a_failed_sample_not_a_lost_section():
    from lab.netguard import UnsafeURL

    def redirecting(*a, **k):
        raise UnsafeURL("example resolves to non-public address 10.0.0.1")
    r = check_deployment("https://x", http=redirecting, **PROBE)
    assert r["ok"] is False and len(r["samples"]) == 3
    assert r["samples"][0]["error"].startswith("blocked redirect")
