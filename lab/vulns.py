"""Dependency vulnerability scanning: parse lockfiles, query the free OSV.dev API."""

import json
import re
import tomllib
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from lab.http import HttpError, request

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_LIMIT = 1000
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
MAX_DETAIL_WORKERS = 8
SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_ALIASES = {"MODERATE": "MEDIUM"}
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


def severity_of(detail: dict | None) -> str:
    """Highest severity label OSV/GHSA metadata states for an advisory; UNKNOWN when none is stated."""
    if not detail:
        return "UNKNOWN"
    labels = [(detail.get("database_specific") or {}).get("severity")]
    for affected in detail.get("affected") or []:
        labels.append((affected.get("database_specific") or {}).get("severity"))
        labels.append((affected.get("ecosystem_specific") or {}).get("severity"))
    best = "UNKNOWN"
    for label in filter(None, labels):
        norm = SEVERITY_ALIASES.get(str(label).upper(), str(label).upper())
        if SEVERITY_RANK.get(norm, 0) > SEVERITY_RANK[best]:
            best = norm
    return best


def fetch_details(ids: set[str], *, http=request) -> dict[str, dict | None]:
    """Fetch advisory records concurrently. A failed lookup maps to None (recorded, never guessed)."""
    def one(vuln_id):
        try:
            resp = http("GET", OSV_VULN_URL.format(urllib.parse.quote(vuln_id)))
        except HttpError:
            return vuln_id, None
        return vuln_id, resp.json() if resp.status == 200 else None
    with ThreadPoolExecutor(MAX_DETAIL_WORKERS) as pool:
        return dict(pool.map(one, sorted(ids)))


def summarize_severity(vulnerable: dict, details: dict) -> dict:
    """Collapse alias IDs (e.g. PYSEC + GHSA for one flaw) into advisories and count them by severity."""
    ids = sorted({i for found in vulnerable.values() for i in found})
    parent = {i: i for i in ids}

    def root(i):
        while parent[i] != i:
            i = parent[i]
        return i
    for i in ids:
        for alias in (details.get(i) or {}).get("aliases") or []:
            if alias in parent:
                parent[root(alias)] = root(i)
    groups: dict[str, list[str]] = {}
    for i in ids:
        groups.setdefault(root(i), []).append(i)
    by_severity = {label: 0 for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
    for members in groups.values():
        by_severity[max((severity_of(details.get(m)) for m in members), key=SEVERITY_RANK.get)] += 1
    return {"advisories": len(groups), "by_severity": by_severity,
            "severity_lookup_failures": sum(1 for i in ids if details.get(i) is None)}
