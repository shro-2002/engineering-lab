import json

import pytest

from lab.vulns import parse_manifest, query_osv
from tests.fakes import FakeHttp, json_response


def test_should_parse_package_lock_v3_and_skip_root_and_links():
    lock = {"packages": {"": {"version": "1.0.0"}, "node_modules/next": {"version": "16.0.0"},
                         "node_modules/a/node_modules/@b/c": {"version": "2.0.0"},
                         "node_modules/linked": {"version": "1.0.0", "link": True}}}
    assert parse_manifest("package-lock.json", json.dumps(lock)) == {("next", "16.0.0"), ("@b/c", "2.0.0")}


def test_should_parse_package_lock_v1():
    lock = {"dependencies": {"lodash": {"version": "4.17.20"}}}
    assert parse_manifest("package-lock.json", json.dumps(lock)) == {("lodash", "4.17.20")}


def test_should_only_take_pinned_requirements():
    text = "Django==5.0.1\nrequests>=2\n# c\nuvicorn[standard]==0.30.0\n-e .\n"
    assert parse_manifest("requirements.txt", text) == {("django", "5.0.1"), ("uvicorn", "0.30.0")}


def test_should_parse_toml_lockfiles():
    text = '[[package]]\nname = "Pillow"\nversion = "10.0.0"\n\n[[package]]\nname = "x"\n'
    assert parse_manifest("uv.lock", text) == {("pillow", "10.0.0")}


def test_should_map_osv_results_to_vulnerable_packages_only():
    http = FakeHttp({("POST", "https://api.osv.dev"): json_response(
        {"results": [{"vulns": [{"id": "GHSA-2"}, {"id": "CVE-1"}]}, {}]})})
    result = query_osv([("npm", "next", "1.0"), ("PyPI", "safe", "1.0")], http=http)
    assert result == {("npm", "next", "1.0"): ["CVE-1", "GHSA-2"]}
    assert http.calls[0][2]["data"]["queries"][0] == {"package": {"ecosystem": "npm", "name": "next"},
                                                      "version": "1.0"}


def test_should_raise_when_osv_unavailable():
    http = FakeHttp({("POST", "https://api.osv.dev"): json_response({}, status=400)})
    with pytest.raises(RuntimeError):
        query_osv([("npm", "a", "1")], http=http)


def test_severity_prefers_highest_stated_label_and_normalises_moderate():
    from lab.vulns import severity_of
    assert severity_of({"database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert severity_of({"affected": [{"ecosystem_specific": {"severity": "low"}},
                                     {"database_specific": {"severity": "CRITICAL"}}]}) == "CRITICAL"
    assert severity_of({"database_specific": {"severity": "weird"}}) == "UNKNOWN"
    assert severity_of(None) == "UNKNOWN"


def test_summarize_merges_aliases_and_counts_failures():
    from lab.vulns import summarize_severity
    vulnerable = {("PyPI", "a", "1"): ["GHSA-1", "PYSEC-1"], ("PyPI", "b", "1"): ["GHSA-1", "GHSA-2"]}
    details = {"GHSA-1": {"aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}},
               "PYSEC-1": {"aliases": ["GHSA-1", "CVE-1"]},
               "GHSA-2": None}
    assert summarize_severity(vulnerable, details) == {
        "advisories": 2, "severity_lookup_failures": 1,
        "by_severity": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 1}}


def test_fetch_details_maps_failures_to_none():
    from lab.http import HttpError
    from lab.vulns import fetch_details

    def http(method, url, **kw):
        if url.endswith("GHSA-down"):
            raise HttpError("boom", url=url)
        if url.endswith("GHSA-404"):
            return json_response({}, 404)
        return json_response({"id": "GHSA-ok"})
    assert fetch_details({"GHSA-ok", "GHSA-down", "GHSA-404"}, http=http) == {
        "GHSA-404": None, "GHSA-down": None, "GHSA-ok": {"id": "GHSA-ok"}}
