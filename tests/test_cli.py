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
