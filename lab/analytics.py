"""Rolling 7/30/90-day trends and regression detection over daily observations.

Rules never extrapolate: when a window lacks the minimum data, the metric is listed under
`insufficient_data`. Failed measurements count as failures (unavailable samples, measurement_failures).
"""

import math
import statistics
from datetime import date as Date

WINDOWS = (7, 30, 90)
RECENT_DAYS = 7  # days_ago 0..6
BASELINE_DAYS = (7, 36)  # days_ago 7..36 inclusive, i.e. calendar days 8-37 back
MIN_RECENT_DAYS, MIN_BASELINE_DAYS = 3, 7
LATENCY_RATIO, LATENCY_MIN_DELTA_MS = 1.5, 100
AVAILABILITY_DROP = 0.05
DURATION_RATIO, DURATION_MIN_DELTA_S, MIN_DURATION_HISTORY = 1.5, 5.0, 5
TEST_RAN = ("passed", "failed")


def _days_ago(end: str, day: str) -> int:
    return (Date.fromisoformat(end) - Date.fromisoformat(day)).days


def _row(date: str, entry: dict) -> dict:
    deploy = entry.get("deployment") or {}
    vulns, tests = entry.get("vulnerabilities") or {}, entry.get("tests")
    samples = deploy.get("samples") or []
    failures = len(entry.get("errors") or []) + sum(1 for s in samples if not s.get("ok"))
    if tests and tests.get("status") not in TEST_RAN:
        failures += 1
    return {
        "date": date,
        "samples": samples,
        "ci": (entry.get("ci") or {}).get("conclusion"),
        "advisories": vulns.get("advisories"),
        "by_severity": vulns.get("by_severity"),
        "tests": tests,
        "failures": failures,
    }


def repo_rows(observations: list[dict], repo: str) -> list[dict]:
    return [_row(o["date"], e) for o in observations for e in o["repos"] if e["repo"] == repo]


def _ok_latencies(rows: list[dict]) -> list[int]:
    return [s["latency_ms"] for r in rows for s in r["samples"] if s.get("ok") and s.get("latency_ms") is not None]


def _availability(rows: list[dict]) -> float | None:
    samples = [s for r in rows for s in r["samples"]]
    return round(sum(1 for s in samples if s.get("ok")) / len(samples), 4) if samples else None


def _percentile(values: list, pct: float):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(pct * len(ordered)) - 1)]  # nearest-rank


def window_stats(rows: list[dict], end: str, days: int) -> dict:
    rows = [r for r in rows if 0 <= _days_ago(end, r["date"]) < days]
    latencies = _ok_latencies(rows)
    ci = [r["ci"] for r in rows if r["ci"]]
    adv = [r["advisories"] for r in rows if r["advisories"] is not None]
    ran = [r["tests"] for r in rows if r["tests"] and r["tests"].get("status") in TEST_RAN]
    rates = [t["pass_rate"] for t in ran if t.get("pass_rate") is not None]
    durations = [t["duration_s"] for t in ran if t.get("duration_s") is not None]
    return {
        "days_observed": len(rows),
        "availability": _availability(rows),
        "latency_p50_ms": _percentile(latencies, 0.5),
        "latency_p95_ms": _percentile(latencies, 0.95),
        "ci_success_rate": round(ci.count("success") / len(ci), 4) if ci else None,
        "advisories_latest": adv[-1] if adv else None,
        "advisories_delta": adv[-1] - adv[0] if len(adv) >= 2 else None,
        "test_runs": len(ran),
        "test_pass_rate": round(statistics.mean(rates), 4) if rates else None,
        "test_duration_median_s": round(statistics.median(durations), 2) if durations else None,
        "measurement_failures": sum(r["failures"] for r in rows),
    }


def _split(rows: list[dict], end: str) -> tuple[list, list]:
    recent = [r for r in rows if 0 <= _days_ago(end, r["date"]) < RECENT_DAYS]
    low, high = BASELINE_DAYS
    return recent, [r for r in rows if low <= _days_ago(end, r["date"]) <= high]


def _deployment_rules(repo: str, recent: list, baseline: list) -> tuple[list, list]:
    found, missing = [], []
    recent_lat = [r for r in recent if _ok_latencies([r])]
    base_lat = [r for r in baseline if _ok_latencies([r])]
    if len(recent_lat) >= MIN_RECENT_DAYS and len(base_lat) >= MIN_BASELINE_DAYS:
        now_ms, base_ms = statistics.median(_ok_latencies(recent)), statistics.median(_ok_latencies(baseline))
        if now_ms > base_ms * LATENCY_RATIO and now_ms - base_ms >= LATENCY_MIN_DELTA_MS:
            found.append(_reg(repo, "latency", "medium", base_ms, now_ms, "7-day median latency (ms) vs baseline"))
    else:
        missing.append("latency")
    sampled_recent = [r for r in recent if r["samples"]]
    sampled_base = [r for r in baseline if r["samples"]]
    if len(sampled_recent) >= MIN_RECENT_DAYS and len(sampled_base) >= MIN_BASELINE_DAYS:
        now_av, base_av = _availability(recent), _availability(baseline)
        if now_av < base_av - AVAILABILITY_DROP:
            found.append(_reg(repo, "availability", "high", base_av, now_av, "7-day availability vs baseline"))
    else:
        missing.append("availability")
    return found, missing


def _test_rules(repo: str, rows: list[dict]) -> tuple[list, list]:
    found, missing = [], []
    ran = [r["tests"] for r in rows if r["tests"] and r["tests"].get("status") in TEST_RAN]
    rates = [t["pass_rate"] for t in ran if t.get("pass_rate") is not None]
    if len(rates) >= 2:
        if rates[-1] < rates[-2]:
            found.append(_reg(repo, "test-pass-rate", "high", rates[-2], rates[-1], "pass rate vs previous run"))
    else:
        missing.append("test-pass-rate")
    durations = [t["duration_s"] for t in ran if t.get("duration_s") is not None]
    prior = durations[-31:-1]
    if len(prior) >= MIN_DURATION_HISTORY:
        base, now = statistics.median(prior), durations[-1]
        if now > base * DURATION_RATIO and now - base >= DURATION_MIN_DELTA_S:
            found.append(_reg(repo, "test-duration", "medium", base, now, "test duration (s) vs prior median"))
    else:
        missing.append("test-duration")
    return found, missing


def _status_rules(repo: str, rows: list[dict], end: str) -> list[dict]:
    found = []
    ci = [r["ci"] for r in rows if r["ci"]]
    if len(ci) >= 2 and ci[-2] == "success" and ci[-1] == "failure":
        found.append(_reg(repo, "ci", "high", ci[-2], ci[-1], "default-branch CI broke"))
    adv = [(r["date"], r["advisories"]) for r in rows if r["advisories"] is not None]
    week_old = [a for d, a in adv if _days_ago(end, d) >= RECENT_DAYS]
    if adv and week_old and adv[-1][1] > week_old[-1]:
        found.append(_reg(repo, "advisories", "high", week_old[-1], adv[-1][1], "advisories vs a week ago"))
    return found


def _reg(repo, metric, severity, baseline, current, detail) -> dict:
    return {"repo": repo, "metric": metric, "severity": severity, "baseline": baseline, "current": current,
            "detail": detail}


def _series(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        t = r["tests"] or {}
        lat = _ok_latencies([r])
        out.append({"date": r["date"], "availability": _availability([r]),
                    "latency_p50_ms": _percentile(lat, 0.5), "ci": r["ci"], "advisories": r["advisories"],
                    "by_severity": r["by_severity"], "test_status": t.get("status"),
                    "test_pass_rate": t.get("pass_rate"), "tests": t.get("tests"),
                    "test_duration_s": t.get("duration_s"), "failures": r["failures"]})
    return out


def build_trends(observations: list[dict], repos: list[str], generated_at: str) -> dict:
    if not observations:
        return {"generated_at": generated_at, "end_date": None, "repos": {}, "regressions": [], "series": {}}
    end = observations[-1]["date"]
    window = [o for o in observations if _days_ago(end, o["date"]) < max(WINDOWS)]
    trends = {"generated_at": generated_at, "end_date": end, "observation_days": len(window),
              "windows": list(WINDOWS), "repos": {}, "regressions": [], "series": {}}
    for repo in repos:
        rows = repo_rows(window, repo)
        recent, baseline = _split(rows, end)
        has_deploy = any(r["samples"] for r in rows)
        dep, dep_missing = _deployment_rules(repo, recent, baseline) if has_deploy else ([], [])
        has_tests = any(r["tests"] for r in rows)
        tst, tst_missing = _test_rules(repo, rows) if has_tests else ([], [])
        trends["regressions"] += dep + tst + _status_rules(repo, rows, end)
        trends["repos"][repo] = {"windows": {str(d): window_stats(rows, end, d) for d in WINDOWS},
                                 "insufficient_data": dep_missing + tst_missing}
        trends["series"][repo] = _series(rows)
    return trends
