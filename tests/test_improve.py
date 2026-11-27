import base64

import pytest

from lab import improve
from lab.findings import Finding
from tests.fakes import FakeGitHub

OWNER = "shro-2002"
RESULT = {"repo": "demo", "default_branch": "main", "ci": {"has_workflows": True},
          "vulnerabilities": {"manifests": ["requirements.txt", "web/package-lock.json", "api/uv.lock"]}}
DEPENDABOT = Finding("demo", "no-dependabot", "low", "t", "a", "config")


def test_should_generate_dependabot_config_per_ecosystem_and_directory():
    config = improve.dependabot_config(RESULT["vulnerabilities"]["manifests"], True)
    assert config.startswith("version: 2\nupdates:\n")
    assert config.count("cooldown:\n      default-days: 7") == 4
    for eco, directory in [("github-actions", "/"), ("npm", "/web"), ("pip", "/"), ("uv", "/api")]:
        assert f'package-ecosystem: "{eco}"\n    directory: "{directory}"' in config


def test_should_plan_only_config_findings():
    plans = improve.plan([DEPENDABOT, Finding("demo", "ci-failing", "high", "t", "a")], [RESULT])
    assert [(p.repo, p.path, p.base) for p in plans] == [("demo", ".github/dependabot.yml", "main")]
    assert "no application code changes" in plans[0].body


def test_should_only_report_plan_when_disabled():
    actions = improve.execute(None, OWNER, improve.plan([DEPENDABOT], [RESULT]), enabled=True, max_per_run=1)
    assert actions == [{"repo": "demo", "action": "planned", "detail": "chore: add Dependabot configuration"}]


def test_should_open_pr_via_branch_and_contents_api():
    gh = FakeGitHub(gets={"/repos/shro-2002/demo/git/ref/heads/main": {"object": {"sha": "abc"}}})
    actions = improve.execute(gh, OWNER, improve.plan([DEPENDABOT], [RESULT]), enabled=True, max_per_run=1)
    assert actions[0]["action"] == "opened"
    methods = [(m, p) for m, p, _ in gh.writes]
    assert methods == [("POST", "/repos/shro-2002/demo/git/refs"),
                       ("PUT", "/repos/shro-2002/demo/contents/.github/dependabot.yml"),
                       ("POST", "/repos/shro-2002/demo/pulls")]
    assert gh.writes[0][2] == {"ref": f"refs/heads/{improve.PR_BRANCH}", "sha": "abc"}
    assert base64.b64decode(gh.writes[1][2]["content"]).decode().startswith("version: 2")
    assert gh.writes[2][2]["base"] == "main"


@pytest.mark.parametrize("gets, reason", [
    ({"/repos/shro-2002/demo/pulls": [{"state": "closed"}]}, "closed by owner"),
    ({"/repos/shro-2002/demo/pulls": [{"state": "open"}]}, "already open"),
    ({"/repos/shro-2002/demo/contents/.github/dependabot.yml": {"sha": "x"}}, "file now exists"),
])
def test_should_never_duplicate_or_reopen_rejected_prs(gets, reason):
    gh = FakeGitHub(gets=gets)
    actions = improve.execute(gh, OWNER, improve.plan([DEPENDABOT], [RESULT]), enabled=True, max_per_run=1)
    assert actions[0]["action"] == "skipped" and reason in actions[0]["detail"]
    assert gh.writes == []


def test_should_respect_per_run_cap():
    other = {**RESULT, "repo": "other"}
    gh = FakeGitHub(gets={f"/repos/shro-2002/{r}/git/ref/heads/main": {"object": {"sha": "s"}}
                          for r in ("demo", "other")})
    plans = improve.plan([DEPENDABOT, Finding("other", "no-dependabot", "low", "t", "a", "config")],
                         [RESULT, other])
    actions = improve.execute(gh, OWNER, plans, enabled=True, max_per_run=1)
    assert [a["action"] for a in actions] == ["opened", "skipped"]


def test_should_refuse_paths_outside_policy():
    rogue = improve.PlannedPR("demo", "main", "src/app.py", "x", "t", "b")
    with pytest.raises(improve.PolicyError):
        improve.execute(None, OWNER, [rogue], enabled=False, max_per_run=1)
