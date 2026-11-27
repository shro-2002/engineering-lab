from lab.findings import evaluate


def repo(**overrides):
    base = {
        "repo": "demo", "archived": False, "errors": [],
        "health": {"license": "MIT", "has_readme": True, "has_tests": True, "has_dependabot": True,
                   "days_since_push": 3},
        "ci": {"has_workflows": True, "conclusion": "success", "workflow": "CI", "run_url": "u"},
        "coverage": {"source": "codecov", "percent": 90.0},
        "vulnerabilities": {"count": 0, "vulnerable": [], "ecosystems": ["PyPI"], "manifests": []},
        "deployment": {"url": None, "ok": None},
    }
    for key, value in overrides.items():
        base[key] = {**base[key], **value} if isinstance(value, dict) else value
    return base


def rules(results):
    return [f.rule for f in evaluate(results)]


def test_should_produce_no_findings_for_healthy_repo():
    assert rules([repo()]) == []


def test_should_flag_each_observed_problem():
    bad = repo(health={"license": None, "has_readme": False, "has_tests": False, "has_dependabot": False,
                       "days_since_push": 400},
               ci={"conclusion": "failure"},
               vulnerabilities={"count": 3, "vulnerable": [{"package": "a", "version": "1", "ids": ["X"]}]},
               deployment={"url": "https://d", "ok": False, "status": 503},
               errors=["tree: boom"])
    assert set(rules([bad])) == {"ci-failing", "vulnerable-dependencies", "deployment-down", "no-license",
                                 "no-readme", "no-tests", "no-dependabot", "stale", "collection-error"}


def test_should_flag_missing_ci_and_coverage():
    assert set(rules([repo(ci={"has_workflows": False, "conclusion": None},
                           coverage={"percent": None})])) == {"no-ci", "no-coverage-reporting"}


def test_should_only_mark_dependabot_finding_as_config_kind():
    findings = evaluate([repo(health={"has_dependabot": False, "license": None})])
    assert {f.rule: f.kind for f in findings} == {"no-dependabot": "config", "no-license": "observe"}


def test_should_skip_archived_repos_and_sort_by_severity():
    findings = evaluate([repo(archived=True, ci={"conclusion": "failure"}),
                         repo(repo="b", health={"has_dependabot": False}, ci={"conclusion": "failure"})])
    assert [(f.repo, f.severity) for f in findings] == [("b", "high"), ("b", "low")]


def test_should_tolerate_partially_collected_repo():
    assert rules([{"repo": "x", "errors": ["repository not found"]}]) == ["collection-error"]


def test_vulnerability_finding_reports_distinct_advisories_not_alias_ids():
    f = evaluate([repo(vulnerabilities={"count": 110, "advisories": 68,
                                        "vulnerable": [{"package": "torch", "version": "2", "ids": ["X"]}]})])
    assert f[0].title.startswith("68 distinct known advisories")
