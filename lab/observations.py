"""Daily observation store: one genuine measurement file per UTC calendar day."""

import json
import re
from pathlib import Path

SCHEMA_VERSION = 1
TEST_STATUSES = frozenset({"passed", "failed", "install-failed", "timeout", "no-results", "error"})
MAX_TESTS = 1_000_000
MAX_DURATION_S = 24 * 3600
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")


def observation_path(root: Path, date: str) -> Path:
    year, month, _ = date.split("-")
    return root / year / month / f"{date}.json"


def has_observation(root: Path, date: str) -> bool:
    return observation_path(root, date).exists()


def _repo_entry(r: dict, tests: dict | None) -> dict:
    vulns = r.get("vulnerabilities")
    return {
        "repo": r["repo"],
        "ci": {"conclusion": (r.get("ci") or {}).get("conclusion"),
               "has_workflows": (r.get("ci") or {}).get("has_workflows")} if r.get("ci") else None,
        "deployment": r.get("deployment"),
        "vulnerabilities": {k: vulns.get(k) for k in ("count", "advisories", "by_severity", "scanned_packages",
                                                      "severity_lookup_failures")} if vulns else None,
        "health": r.get("health"),
        "coverage": r.get("coverage"),
        "tests": tests,
        "errors": r.get("errors", []),
    }


def build_observation(*, date: str, measured_at: str, results: list[dict], tests: dict[str, dict],
                      trigger: str, run_id: str | None) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "date": date,
        "measured_at": measured_at,
        "trigger": trigger,
        "run_id": run_id,
        "repos": [_repo_entry(r, tests.get(r["repo"])) for r in results],
    }


def write_observation(root: Path, observation: dict) -> Path | None:
    """Create today's file exclusively. Returns None if one already exists (duplicate prevention)."""
    path = observation_path(root, observation["date"])
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(observation, indent=2, sort_keys=True) + "\n"
    try:
        with open(path, "x", encoding="utf-8") as fh:
            fh.write(payload)
    except FileExistsError:
        return None
    (root / "latest.json").write_text(payload, encoding="utf-8")
    return path


def load_observations(root: Path) -> list[dict]:
    """All stored observations, oldest first. A corrupt file raises: our own history must stay valid."""
    loaded = []
    for path in sorted(root.glob("[0-9][0-9][0-9][0-9]/[0-9][0-9]/*.json")):
        loaded.append(json.loads(path.read_text(encoding="utf-8")))
    return sorted(loaded, key=lambda o: o["date"])


def _int_in_range(value, upper) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= upper


def _number_in_range(value, upper) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= upper


def validate_test_result(data, repo: str) -> dict:
    """Strictly validate an untrusted artifact from a regression job. Anything off becomes invalid-result."""
    def invalid(reason):
        return {"status": "invalid-result", "error": reason}
    if not isinstance(data, dict) or data.get("repo") != repo:
        return invalid("artifact missing or for another repository")
    if data.get("status") not in TEST_STATUSES:
        return invalid("unknown status")
    counts = [data.get(k) for k in ("tests", "passed", "failed", "errors", "skipped")]
    if not all(_int_in_range(c, MAX_TESTS) for c in counts) or counts[0] != sum(counts[1:]):
        return invalid("counts are not consistent integers")
    for key in ("duration_s", "install_duration_s"):
        if data.get(key) is not None and not _number_in_range(data[key], MAX_DURATION_S):
            return invalid(f"{key} out of range")
    commit = data.get("commit")
    if commit is not None and not (isinstance(commit, str) and SHA_PATTERN.fullmatch(commit)):
        return invalid("commit is not a SHA")
    run = counts[1] + counts[2] + counts[3]
    if data["status"] == "passed" and (counts[2] or counts[3] or not run):
        return invalid("status passed contradicts counts")
    return {
        "status": data["status"], "tests": counts[0], "passed": counts[1], "failed": counts[2],
        "errors": counts[3], "skipped": counts[4], "pass_rate": round(counts[1] / run, 4) if run else None,
        "duration_s": data.get("duration_s"), "install_duration_s": data.get("install_duration_s"),
        "commit": commit,
    }


def load_test_results(results_dir: Path | None, repos: list[str]) -> dict[str, dict]:
    """Map each allowlisted repo to a validated result, or an explicit 'missing' record."""
    out = {}
    for repo in repos:
        # Only the artifact named for this repo counts; a file another job dropped elsewhere is ignored.
        path = results_dir / f"regression-{repo}" / f"{repo}.json" if results_dir else None
        if not path or not path.is_file():
            out[repo] = {"status": "missing", "error": "no result artifact (job failed or did not run)"}
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            data = None
        out[repo] = validate_test_result(data, repo)
    return out
