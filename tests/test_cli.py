import json
import logging

import pytest

import lab.__main__ as cli
from lab.guard import ScopeError

CONFIG = 'owner = "shro-2002"\nrepos = ["a", "b"]\n[pull_requests]\nenabled = true\n'


def healthy(name):
    return {"repo": name, "url": f"https://github.com/shro-2002/{name}", "default_branch": "main",
            "health": {"license": "MIT", "has_readme": True, "has_tests": True, "has_dependabot": True,
                       "days_since_push": 1, "open_issues": 0, "open_prs": 0},
            "ci": {"has_workflows": True, "conclusion": "success"}, "coverage": {"percent": None},
            "vulnerabilities": {"count": 0, "scanned_packages": 0, "ecosystems": [], "manifests": []},
            "deployment": {"url": None, "ok": None}, "errors": []}


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    (tmp_path / "config.toml").write_text(CONFIG)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.delenv("MAINTENANCE_TOKEN", raising=False)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))
    monkeypatch.setattr(cli, "collect_repo", lambda gh, owner, name, **kw: healthy(name))
    return tmp_path


def run(ws, *extra):
    return cli.main(["run", "--config", str(ws / "config.toml"), "--reports-dir", str(ws / "reports"),
                     "--date", "2026-11-27", *extra])


def test_should_write_report_and_signal_change(workspace):
    assert run(workspace) == 0
    assert (workspace / "reports/2026/11/2026-11-27.md").exists()
    assert "changed=true" in (workspace / "out").read_text()
    assert "Engineering health report" in (workspace / "summary").read_text()


def test_should_not_write_when_observations_unchanged(workspace):
    run(workspace)
    (workspace / "out").write_text("")
    (workspace / "reports/2026/11/2026-11-27.md").unlink()
    assert run(workspace) == 0
    assert not (workspace / "reports/2026/11/2026-11-27.md").exists()
    assert "changed=false" in (workspace / "out").read_text()


def test_dry_run_should_write_nothing(workspace, capsys):
    assert run(workspace, "--dry-run") == 0
    assert not (workspace / "reports").exists()
    assert "changed=false" in (workspace / "out").read_text()
    assert "# Engineering health report" in capsys.readouterr().out


def test_should_refuse_misleading_report_when_most_repos_fail(workspace, monkeypatch):
    monkeypatch.setattr(cli, "collect_repo", lambda gh, owner, name, **kw: {"repo": name, "errors": ["x"]})
    assert run(workspace) == 1
    assert not (workspace / "reports").exists()


def test_should_abort_on_scope_violation(workspace, monkeypatch):
    def violate(*a, **k):
        raise ScopeError("org repo")
    monkeypatch.setattr(cli, "collect_repo", violate)
    assert run(workspace) == 3


def test_should_fail_without_token(workspace, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN")
    assert run(workspace) == 2


def test_should_plan_but_not_open_prs_without_maintenance_token(workspace, monkeypatch, caplog):
    def needs_dependabot(gh, owner, name, **kw):
        r = healthy(name)
        r["health"]["has_dependabot"] = False
        r["vulnerabilities"].update(ecosystems=["npm"], manifests=["package-lock.json"])
        return r
    monkeypatch.setattr(cli, "collect_repo", needs_dependabot)
    caplog.set_level(logging.INFO, logger="lab")
    assert run(workspace) == 0
    assert "improvement a: planned" in caplog.text
    report = json.loads((workspace / "reports/latest.json").read_text())
    assert {f["rule"] for f in report["findings"]} == {"no-dependabot", "no-coverage-reporting"}


SHA = "c" * 40


def run_at(ws, date, *extra):
    return cli.main(["run", "--config", str(ws / "config.toml"), "--reports-dir", str(ws / "reports"),
                     "--date", date, *extra])


def outputs(ws):
    return dict(line.split("=", 1) for line in (ws / "out").read_text().splitlines() if "=" in line)


def test_should_record_one_observation_per_day_with_trends(workspace):
    assert run(workspace, "--trigger", "schedule") == 0
    obs_file = workspace / "observations/2026/11/2026-11-27.json"
    assert json.loads(obs_file.read_text())["trigger"] == "schedule"
    assert json.loads((workspace / "analytics/trends.json").read_text())["end_date"] == "2026-11-27"
    assert outputs(workspace)["observation"] == "true"
    first = obs_file.read_text()
    (workspace / "out").write_text("")
    assert run(workspace, "--trigger", "fallback") == 0
    assert obs_file.read_text() == first
    assert outputs(workspace) | {"date": "x"} == {"changed": "false", "report": "false", "observation": "false",
                                                  "date": "x"}


def test_dry_run_records_no_observation(workspace):
    run(workspace, "--dry-run")
    assert not (workspace / "observations").exists()


@pytest.mark.integration
def test_multi_day_pipeline_builds_history_without_duplicates(workspace, monkeypatch):
    """Integration: three simulated days through collect -> observation -> analytics -> report dedupe."""
    latency = {"2026-11-25": 100, "2026-11-26": 110, "2026-11-27": 105}
    current = {}

    def collect(gh, owner, name, **kw):
        r = healthy(name)
        r["deployment"] = {"url": "https://x", "ok": True, "status": 200, "latency_ms": latency[current["d"]],
                           "error": None, "samples": [{"ok": True, "status": 200,
                                                       "latency_ms": latency[current["d"]], "error": None}]}
        return r
    monkeypatch.setattr(cli, "collect_repo", collect)
    results_dir = workspace / "results"
    results_dir.mkdir()
    for name in ("a",):
        (results_dir / f"regression-{name}").mkdir()
        (results_dir / f"regression-{name}" / f"{name}.json").write_text(json.dumps(
            {"repo": name, "status": "passed", "tests": 5, "passed": 5, "failed": 0, "errors": 0, "skipped": 0,
             "duration_s": 2.0, "install_duration_s": 9.0, "commit": SHA}))
    (workspace / "config.toml").write_text(
        CONFIG + '[[regression]]\nrepo = "a"\ninstall = "pyproject-group"\ngroup = "dev"\n')
    for date in latency:
        current["d"] = date
        assert run_at(workspace, date, "--test-results", str(results_dir)) == 0
        assert run_at(workspace, date, "--test-results", str(results_dir)) == 0  # same-day rerun: no-op
    observations = sorted((workspace / "observations").glob("2026/11/*.json"))
    assert [p.stem for p in observations] == list(latency)
    trends = json.loads((workspace / "analytics/trends.json").read_text())
    assert trends["observation_days"] == 3
    assert [s["latency_p50_ms"] for s in trends["series"]["a"]] == [100, 110, 105]
    assert trends["series"]["a"][-1]["tests"] == 5
    assert trends["series"]["b"][-1]["test_status"] is None
    assert len(list((workspace / "reports").glob("2026/11/*.md"))) == 1  # report unchanged across days


def test_check_today_reports_missing_then_present(workspace):
    obs_dir = workspace / "observations"
    assert cli.main(["check-today", "--observations-dir", str(obs_dir), "--date", "2026-11-27"]) == 0
    assert outputs(workspace)["needed"] == "true"
    run(workspace)
    (workspace / "out").write_text("")
    cli.main(["check-today", "--observations-dir", str(obs_dir), "--date", "2026-11-27"])
    assert outputs(workspace)["needed"] == "false"


REG_CONFIG = CONFIG + '[[regression]]\nrepo = "b"\ninstall = "requirements"\nrequirements = "r.txt"\n'
OWNED = {"full_name": "shro-2002/b", "owner": {"login": "shro-2002", "type": "User"}, "private": False,
         "visibility": "public", "fork": False}


def test_regression_matrix_emits_only_in_scope_repos(workspace, monkeypatch):
    (workspace / "config.toml").write_text(REG_CONFIG)
    monkeypatch.setattr(cli.GitHub, "get", lambda self, path, params=None: OWNED)
    assert cli.main(["regression-matrix", "--config", str(workspace / "config.toml")]) == 0
    assert outputs(workspace)["matrix"] == '[{"repo":"b"}]'


def test_regression_matrix_aborts_on_fork(workspace, monkeypatch):
    (workspace / "config.toml").write_text(REG_CONFIG)
    monkeypatch.setattr(cli.GitHub, "get", lambda self, path, params=None: {**OWNED, "fork": True})
    assert cli.main(["regression-matrix", "--config", str(workspace / "config.toml")]) == 3


def test_regression_matrix_aborts_on_missing_repo(workspace, monkeypatch):
    (workspace / "config.toml").write_text(REG_CONFIG)
    monkeypatch.setattr(cli.GitHub, "get", lambda self, path, params=None: None)
    assert cli.main(["regression-matrix", "--config", str(workspace / "config.toml")]) == 3


def test_regression_run_writes_result_and_refuses_unlisted_repo(workspace, monkeypatch):
    (workspace / "config.toml").write_text(REG_CONFIG)
    monkeypatch.setattr(cli, "run_regression", lambda spec, workdir: {
        "repo": spec.repo, "status": "passed", "tests": 1, "passed": 1, "duration_s": 0.1})
    out = workspace / "res" / "b.json"
    args = ["regression-run", "--config", str(workspace / "config.toml"), "--workdir", str(workspace)]
    assert cli.main([*args, "--repo", "b", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["status"] == "passed"
    assert cli.main([*args, "--repo", "a", "--out", str(out)]) == 1


def test_invalid_regression_config_fails_run(workspace):
    (workspace / "config.toml").write_text(CONFIG + '[[regression]]\nrepo = "a"\ninstall = "curl | sh"\n')
    assert run(workspace) == 1


def test_observation_day_is_utc_so_late_runs_land_on_the_commit_date():
    from datetime import datetime, timezone
    # 2026-11-29 20:47 UTC is already 2026-11-30 in IST; the commit is dated 2026-11-29 (UTC).
    assert cli.today_utc(datetime(2026, 11, 29, 20, 47, tzinfo=timezone.utc)) == "2026-11-29"
    assert cli.today_utc(datetime(2026, 12, 1, 2, 58, tzinfo=timezone.utc)) == "2026-12-01"
