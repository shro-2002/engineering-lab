"""Snapshot building, change fingerprinting and Markdown/JSON report rendering."""

import copy
import hashlib
import json
from pathlib import Path

# Bump when report rendering changes meaningfully, so the next run regenerates the report once.
# 2: vulnerability counts are distinct advisories (aliases merged), matching the dashboard.
REPORT_FORMAT = 2
VOLATILE_REPO_FIELDS = (("health", "days_since_push"), ("deployment", "latency_ms"), ("deployment", "samples"))
TRACKED_FIELDS = (
    ("ci", "conclusion"), ("vulnerabilities", "count"), ("deployment", "ok"), ("coverage", "percent"),
    ("health", "has_tests"), ("health", "license"), ("health", "open_issues"), ("health", "open_prs"),
)


def build_snapshot(date: str, generated_at: str, results: list[dict], findings: list) -> dict:
    return {
        "date": date,
        "generated_at": generated_at,
        "repos": results,
        "findings": [f.to_dict() for f in findings],
    }


def fingerprint(snapshot: dict) -> str:
    """Hash of the observations that matter. Ignores timestamps, latency and day counters so an
    unchanged portfolio produces the same fingerprint and therefore no new commit."""
    repos = copy.deepcopy(snapshot["repos"])
    for repo in repos:
        for section, key in VOLATILE_REPO_FIELDS:
            (repo.get(section) or {}).pop(key, None)
    findings = sorted((f["repo"], f["rule"], f["severity"]) for f in snapshot["findings"])
    payload = json.dumps({"format": REPORT_FORMAT, "repos": repos, "findings": findings}, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def _get(repo: dict, section: str, key: str):
    return (repo.get(section) or {}).get(key)


def changes_since(previous: dict | None, current: dict) -> list[str]:
    if not previous:
        return ["First report: no previous snapshot to compare against."]
    lines = []
    before = {r["repo"]: r for r in previous.get("repos", [])}
    for repo in current["repos"]:
        old = before.get(repo["repo"])
        if old is None:
            lines.append(f"`{repo['repo']}`: added to monitoring")
            continue
        for section, key in TRACKED_FIELDS:
            a, b = _get(old, section, key), _get(repo, section, key)
            if a != b:
                lines.append(f"`{repo['repo']}`: {section}.{key} {a} → {b}")
    old_keys = {(f["repo"], f["rule"]) for f in previous.get("findings", [])}
    new_keys = {(f["repo"], f["rule"]) for f in current["findings"]}
    lines += [f"`{r}`: new finding `{rule}`" for r, rule in sorted(new_keys - old_keys)]
    lines += [f"`{r}`: resolved `{rule}`" for r, rule in sorted(old_keys - new_keys)]
    return lines or ["No tracked metric changed."]


def _cell_ci(r):
    ci = r.get("ci")
    if ci is None:
        return "?"
    return ci["conclusion"] or ("no runs" if ci["has_workflows"] else "none")


def _cell_deploy(r):
    d = r.get("deployment") or {}
    if not d.get("url"):
        return "–"
    if d.get("ok") is None:
        return "not measured"
    return f"up {d['latency_ms']}ms" if d["ok"] else f"DOWN ({d['status']})"


def _summary_row(r: dict) -> str:
    h, v, c = r.get("health") or {}, r.get("vulnerabilities"), r.get("coverage") or {}
    cov = f"{c['percent']:.1f}%" if c.get("percent") is not None else "–"
    vulns = "?" if v is None else (str(v.get("advisories", v["count"])) if v["scanned_packages"] else "n/a")
    tests = "yes" if h.get("has_tests") else "no"
    return (f"| [{r['repo']}]({r.get('url', '')}) | {_cell_ci(r)} | {tests} | {cov} | {vulns} | "
            f"{_cell_deploy(r)} | {h.get('open_issues', '?')}/{h.get('open_prs', '?')} | "
            f"{h.get('community_score', '?')} |")


def render_markdown(snapshot: dict, previous: dict | None) -> str:
    out = [
        f"# Engineering health report: {snapshot['date']}",
        "",
        f"Generated {snapshot['generated_at']} from live observations of {len(snapshot['repos'])} repositories "
        "(GitHub REST API, OSV.dev, Codecov public API, HTTPS probes). No LLM was used.",
        "",
        "## Summary",
        "",
        "| Repo | CI | Tests | Coverage | Vulns | Deployment | Issues/PRs | Community % |",
        "|---|---|---|---|---|---|---|---|",
        *(_summary_row(r) for r in snapshot["repos"]),
        "",
        "`Vulns` = distinct OSV advisories (alias IDs merged). `n/a` = no lockfile with pinned versions to scan. "
        "`–` = not configured.",
        "",
        "## Changes since previous report",
        "",
        *(f"- {line}" for line in changes_since(previous, snapshot)),
        "",
        "## Findings",
        "",
    ]
    findings = [f for f in snapshot["findings"] if f["rule"] != "collection-error"]
    out += [f"- **{f['severity']}** `{f['repo']}` {f['title']}. {f['action']}" for f in findings] or ["- None."]
    notes = [f for f in snapshot["findings"] if f["rule"] == "collection-error"]
    if notes:
        out += ["", "## Collection notes", "", *(f"- `{f['repo']}` {f['title']}" for f in notes)]
    return "\n".join(out) + "\n"


def load_previous(reports_dir: Path) -> dict | None:
    latest = reports_dir / "latest.json"
    return json.loads(latest.read_text()) if latest.exists() else None


def write_report(reports_dir: Path, snapshot: dict, markdown: str) -> list[Path]:
    year, month, _ = snapshot["date"].split("-")
    day_dir = reports_dir / year / month
    day_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({**snapshot, "fingerprint": fingerprint(snapshot)}, indent=2, sort_keys=True) + "\n"
    paths = [day_dir / f"{snapshot['date']}.md", day_dir / f"{snapshot['date']}.json", reports_dir / "latest.json"]
    paths[0].write_text(markdown)
    paths[1].write_text(payload)
    paths[2].write_text(payload)
    return paths
