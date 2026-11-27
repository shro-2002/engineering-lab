from datetime import date, timedelta

from lab.analytics import build_trends, window_stats, repo_rows

END = date(2026, 12, 31)


def day(offset):
    return (END - timedelta(days=offset)).isoformat()


def entry(repo="web", *, latency=100, ok=(True, True, True), ci="success", advisories=0, tests=None, errors=()):
    samples = [{"ok": good, "status": 200 if good else 503, "latency_ms": latency if good else None,
                "error": None if good else "HTTP 503"} for good in ok]
    return {"repo": repo, "ci": {"conclusion": ci}, "deployment": {"url": "https://w", "samples": samples},
            "vulnerabilities": {"advisories": advisories, "by_severity": {"HIGH": advisories}},
            "tests": tests, "errors": list(errors)}


def history(days, make):
    """Observations for days_ago = days-1 .. 0, oldest first; make(days_ago) -> list of repo entries."""
    return [{"date": day(ago), "repos": make(ago)} for ago in range(days - 1, -1, -1)]


def run(observations, repos=("web",)):
    return build_trends(observations, list(repos), "now")


def metrics(trends):
    return {(r["repo"], r["metric"]) for r in trends["regressions"]}


def test_empty_history_produces_empty_trends():
    assert run([])["regressions"] == [] and run([])["end_date"] is None


def test_windows_compute_availability_latency_and_failures():
    obs = history(10, lambda ago: [entry(latency=100 + ago, ok=(True, ago != 0, True))])
    stats = run(obs)["repos"]["web"]["windows"]["7"]
    assert stats["days_observed"] == 7
    assert stats["availability"] == round(20 / 21, 4)
    assert stats["latency_p50_ms"] == 103 and stats["latency_p95_ms"] == 106
    assert stats["measurement_failures"] == 1 and stats["ci_success_rate"] == 1.0


def test_stable_history_has_no_regressions_and_full_data():
    trends = run(history(40, lambda ago: [entry()]))
    assert trends["regressions"] == []
    assert trends["repos"]["web"]["insufficient_data"] == []
    assert len(trends["series"]["web"]) == 40 and trends["observation_days"] == 40


def test_short_history_is_flagged_insufficient_not_extrapolated():
    trends = run(history(3, lambda ago: [entry(latency=900 if ago == 0 else 100)]))
    assert trends["regressions"] == []
    assert set(trends["repos"]["web"]["insufficient_data"]) == {"latency", "availability"}


def test_latency_regression_requires_ratio_and_absolute_delta():
    slow = run(history(40, lambda ago: [entry(latency=400 if ago < 7 else 200)]))
    assert ("web", "latency") in metrics(slow)
    small = run(history(40, lambda ago: [entry(latency=90 if ago < 7 else 50)]))  # 1.8x but only +40 ms
    assert ("web", "latency") not in metrics(small)


def test_availability_deterioration_detected():
    trends = run(history(40, lambda ago: [entry(ok=(True, False, False) if ago < 7 else (True, True, True))]))
    reg = next(r for r in trends["regressions"] if r["metric"] == "availability")
    assert reg["baseline"] == 1.0 and reg["current"] == round(7 / 21, 4) and reg["severity"] == "high"


def test_ci_break_and_advisory_increase_detected():
    trends = run(history(10, lambda ago: [entry(ci="failure" if ago == 0 else "success",
                                                advisories=5 if ago < 2 else 3)]))
    assert {("web", "ci"), ("web", "advisories")} <= metrics(trends)


def test_test_pass_rate_drop_and_duration_regression():
    def make(ago):
        rate, duration = (0.9, 40.0) if ago == 0 else (1.0, 10.0)
        return [entry(tests={"status": "passed" if rate == 1 else "failed", "pass_rate": rate,
                             "duration_s": duration})]
    assert {("web", "test-pass-rate"), ("web", "test-duration")} <= metrics(run(history(8, make)))


def test_failed_test_measurements_count_as_failures_not_runs():
    obs = history(3, lambda ago: [entry(tests={"status": "install-failed"})])
    stats = run(obs)["repos"]["web"]["windows"]["7"]
    assert stats["test_runs"] == 0 and stats["test_pass_rate"] is None and stats["measurement_failures"] == 3


def test_repo_without_deployment_or_tests_has_no_inapplicable_insufficiency():
    bare = {"repo": "lib", "ci": {"conclusion": "success"}, "deployment": {"url": None, "samples": []},
            "vulnerabilities": None, "tests": None, "errors": []}
    trends = run(history(2, lambda ago: [bare]), repos=("lib",))
    assert trends["repos"]["lib"]["insufficient_data"] == []
    assert trends["repos"]["lib"]["windows"]["30"]["availability"] is None


def test_missing_days_leave_gaps_and_old_data_falls_out_of_window():
    obs = [o for o in history(120, lambda ago: [entry()]) if o["date"] != day(3)]
    trends = run(obs)
    assert trends["observation_days"] == 89
    assert day(3) not in [s["date"] for s in trends["series"]["web"]]
    assert window_stats(repo_rows(obs, "web"), day(0), 7)["days_observed"] == 6


def test_repo_absent_from_observation_is_skipped_per_repo():
    obs = history(2, lambda ago: [entry()])
    assert run(obs, repos=("web", "new"))["series"]["new"] == []
