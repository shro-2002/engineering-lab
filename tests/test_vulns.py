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
