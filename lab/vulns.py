"""Dependency vulnerability scanning: parse lockfiles, query the free OSV.dev API."""

import json
import re
import tomllib

from lab.http import request

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_LIMIT = 1000
PINNED_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)")

# Manifest file name -> (ecosystem, parser name). Only files that pin exact versions are scanned;
# unpinned ranges cannot be checked honestly.
MANIFESTS = {
    "package-lock.json": "npm",
    "requirements.txt": "PyPI",
    "poetry.lock": "PyPI",
    "uv.lock": "PyPI",
}


def parse_package_lock(text: str) -> set[tuple[str, str]]:
    data = json.loads(text)
    found = set()
    for path, info in (data.get("packages") or {}).items():
        if path and "node_modules/" in path and info.get("version") and not info.get("link"):
            found.add((path.rsplit("node_modules/", 1)[1], info["version"]))
    for name, info in (data.get("dependencies") or {}).items():  # lockfile v1
        if isinstance(info, dict) and info.get("version"):
            found.add((name, info["version"]))
    return found


def parse_requirements(text: str) -> set[tuple[str, str]]:
    return {(m.group(1).lower(), m.group(2)) for m in map(PINNED_REQUIREMENT.match, text.splitlines()) if m}


def parse_toml_lock(text: str) -> set[tuple[str, str]]:
    return {(p["name"].lower(), p["version"]) for p in tomllib.loads(text).get("package", [])
            if p.get("name") and p.get("version")}


def parse_manifest(filename: str, text: str) -> set[tuple[str, str]]:
    if filename == "package-lock.json":
        return parse_package_lock(text)
    if filename == "requirements.txt":
        return parse_requirements(text)
    return parse_toml_lock(text)


def query_osv(packages: list[tuple[str, str, str]], *, http=request) -> dict[tuple[str, str, str], list[str]]:
    """packages: [(ecosystem, name, version)]. Returns {package: [vuln ids]} for vulnerable ones only."""
    vulnerable = {}
    for start in range(0, len(packages), OSV_BATCH_LIMIT):
        chunk = packages[start:start + OSV_BATCH_LIMIT]
        queries = [{"package": {"ecosystem": eco, "name": name}, "version": ver} for eco, name, ver in chunk]
        resp = http("POST", OSV_BATCH_URL, data={"queries": queries})
        if resp.status != 200:
            raise RuntimeError(f"OSV query failed: HTTP {resp.status}")
        for pkg, result in zip(chunk, resp.json().get("results", [])):
            ids = sorted(v["id"] for v in result.get("vulns", []) or [])
            if ids:
                vulnerable[pkg] = ids
    return vulnerable
