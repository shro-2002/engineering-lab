"""Collect observed health metrics for one repository. Read-only; never writes anywhere."""

import re
import socket
import statistics
import time
import urllib.parse
from datetime import datetime

from lab.github import GitHubError
from lab.guard import assert_in_scope
from lab.http import HttpError, request
from lab.netguard import UnsafeURL, safe_opener, sanitize_text, validate_public_https
from lab.vulns import MANIFESTS, fetch_details, parse_manifest, query_osv, summarize_severity

MAX_MANIFESTS_PER_REPO = 10
DEPLOY_TIMEOUT_S = 15
DEPLOY_SAMPLES = 3
MAX_PROBE_BYTES = 1_000_000  # a slow-drip endless body cannot stall the job
SAMPLE_GAP_S = 2.0
SKIP_DIRS = re.compile(r"(^|/)(node_modules|vendor|\.venv|venv|dist|build)/")
TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|_test\.(py|go)$|\.(test|spec)\.[jt]sx?$")
CODECOV_URL = "https://api.codecov.io/api/v2/github/{owner}/repos/{name}/"


def _section(errors: list, label: str, fn, default=None):
    """Run one collection step; record (not raise) ordinary failures so a partial report stays honest."""
    try:
        return fn()
    except (GitHubError, HttpError, RuntimeError, ValueError, KeyError) as err:
        errors.append(sanitize_text(f"{label}: {err}"))
        return default


def _health(gh, base: str, meta: dict, paths: list[str], now: datetime) -> dict:
    community = gh.get(f"{base}/community/profile") or {}
    files = community.get("files") or {}
    open_prs = len(gh.get(f"{base}/pulls", {"state": "open", "per_page": 100}) or [])
    pushed = datetime.fromisoformat(meta["pushed_at"].replace("Z", "+00:00"))
    return {
        "community_score": community.get("health_percentage"),
        "has_readme": bool(files.get("readme")),
        "license": (meta.get("license") or {}).get("spdx_id"),
        "has_security_policy": any(p.upper().endswith("SECURITY.MD") for p in paths),
        "has_dependabot": ".github/dependabot.yml" in paths or ".github/dependabot.yaml" in paths,
        "has_tests": any(TEST_PATH.search(p) for p in paths),
        "open_issues": meta.get("open_issues_count", 0) - open_prs,
        "open_prs": open_prs,
        "days_since_push": (now - pushed).days,
    }


def _ci(gh, base: str, branch: str, paths: list[str]) -> dict:
    workflows = [p for p in paths if re.match(r"^\.github/workflows/[^/]+\.ya?ml$", p)]
    result = {"has_workflows": bool(workflows), "conclusion": None, "workflow": None, "run_url": None}
    if not workflows:
        return result
    runs = gh.get(f"{base}/actions/runs", {"branch": branch, "status": "completed", "per_page": 1,
                                           "exclude_pull_requests": "true"}) or {}
    latest = (runs.get("workflow_runs") or [None])[0]
    if latest:
        result.update(conclusion=latest["conclusion"], workflow=latest["name"], run_url=latest["html_url"])
    return result


def _vulnerabilities(gh, base: str, branch: str, paths: list[str], http) -> dict:
    manifests = [p for p in paths if p.rsplit("/", 1)[-1] in MANIFESTS and not SKIP_DIRS.search(p)]
    manifests = sorted(manifests)[:MAX_MANIFESTS_PER_REPO]
    packages = set()
    for path in manifests:
        raw = gh.get_raw(f"{base}/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(branch)}")
        if raw:
            filename = path.rsplit("/", 1)[-1]
            packages |= {(MANIFESTS[filename], n, v) for n, v in parse_manifest(filename, raw.decode())}
    vulnerable = query_osv(sorted(packages), http=http) if packages else {}
    all_ids = {i for ids in vulnerable.values() for i in ids}
    details = fetch_details(all_ids, http=http) if all_ids else {}
    return {
        **summarize_severity(vulnerable, details),
        "manifests": manifests,
        "ecosystems": sorted({eco for eco, _, _ in packages}),
        "scanned_packages": len(packages),
        "count": sum(len(ids) for ids in vulnerable.values()),
        "vulnerable": [{"ecosystem": e, "package": n, "version": v, "ids": ids}
                       for (e, n, v), ids in sorted(vulnerable.items())],
    }


def _coverage(owner: str, name: str, http) -> dict:
    resp = http("GET", CODECOV_URL.format(owner=owner, name=name), retries=1)
    if resp.status != 200:
        return {"source": None, "percent": None}
    totals = resp.json().get("totals") or {}
    percent = totals.get("coverage")
    return {"source": "codecov" if percent is not None else None, "percent": percent}


def deployment_url(meta: dict, override: str | None) -> str | None:
    url = override or meta.get("homepage") or None
    if not url and meta.get("has_pages"):
        url = f"https://{meta['owner']['login'].lower()}.github.io/{meta['name']}/"
    return url if url and url.startswith("https://") else None


def _probe(url: str, http, clock, opener) -> dict:
    start = clock()
    try:
        resp = http("GET", url, timeout=DEPLOY_TIMEOUT_S, retries=0, opener=opener, max_bytes=MAX_PROBE_BYTES)
    except HttpError as err:
        return {"ok": False, "status": err.status, "latency_ms": None, "error": sanitize_text(err)}
    except UnsafeURL as err:  # a redirect hop failed the SSRF policy: one failed sample, not a lost section
        return {"ok": False, "status": None, "latency_ms": None, "error": sanitize_text(f"blocked redirect: {err}")}
    latency = round((clock() - start) * 1000)
    return {"ok": 200 <= resp.status < 400, "status": resp.status, "latency_ms": latency, "error": None}


def check_deployment(url: str | None, http=request, clock=time.monotonic, *, sleep=time.sleep,
                     resolver=socket.getaddrinfo, samples: int = DEPLOY_SAMPLES) -> dict:
    """Probe a deployment several times. ok = majority of samples healthy; every sample is kept."""
    result = {"url": url, "ok": None, "status": None, "latency_ms": None, "error": None, "samples": []}
    if not url:
        return result
    try:
        validate_public_https(url, resolver)
    except UnsafeURL as err:
        return {**result, "error": sanitize_text(f"blocked: {err}")}
    opener = safe_opener(resolver)
    probes = []
    for index in range(samples):
        if index:
            sleep(SAMPLE_GAP_S)
        probes.append(_probe(url, http, clock, opener))
    healthy = [p for p in probes if p["ok"]]
    representative = healthy[-1] if len(healthy) * 2 > len(probes) else next(p for p in probes if not p["ok"])
    latencies = [p["latency_ms"] for p in healthy]
    return {**result, "ok": representative["ok"], "status": representative["status"],
            "latency_ms": round(statistics.median(latencies)) if latencies else None,
            "error": representative["error"], "samples": probes}


def collect_repo(gh, owner: str, name: str, *, now: datetime, deploy_override: str | None = None,
                 http=request, resolver=socket.getaddrinfo, sleep=time.sleep) -> dict:
    """Collect one repo. ScopeError propagates (fatal); other failures land in 'errors'."""
    base = f"/repos/{owner}/{name}"
    meta = gh.get(base)
    if meta is None:
        return {"repo": name, "errors": ["repository not found or not visible"]}
    assert_in_scope(meta, owner)
    branch = meta["default_branch"]
    errors: list[str] = []
    tree = _section(errors, "tree", lambda: gh.get(f"{base}/git/trees/{urllib.parse.quote(branch)}",
                                                   {"recursive": "1"}), {}) or {}
    paths = [e["path"] for e in tree.get("tree", []) if e.get("type") == "blob"]
    if tree.get("truncated"):
        errors.append("tree: truncated by GitHub; file-based checks may be incomplete")
    return {
        "repo": name,
        "url": meta["html_url"],
        "default_branch": branch,
        "archived": meta.get("archived", False),
        "language": meta.get("language"),
        "pushed_at": meta["pushed_at"],
        "health": _section(errors, "health", lambda: _health(gh, base, meta, paths, now)),
        "ci": _section(errors, "ci", lambda: _ci(gh, base, branch, paths)),
        "coverage": _section(errors, "coverage", lambda: _coverage(owner, name, http)),
        "vulnerabilities": _section(errors, "vulnerabilities",
                                    lambda: _vulnerabilities(gh, base, branch, paths, http)),
        "deployment": _section(errors, "deployment",
                               lambda: check_deployment(deployment_url(meta, deploy_override), http=http,
                                                        sleep=sleep, resolver=resolver)),
        "errors": errors,
    }
