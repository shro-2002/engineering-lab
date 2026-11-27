import copy

from lab.findings import Finding
from lab.report import build_snapshot, changes_since, fingerprint, load_previous, render_markdown, write_report

REPO = {"repo": "demo", "url": "https://github.com/shro-2002/demo",
        "health": {"open_issues": 1, "open_prs": 0, "has_tests": True, "license": "MIT", "days_since_push": 2,
                   "community_score": 57},
        "ci": {"has_workflows": True, "conclusion": "success"},
        "coverage": {"percent": 88.25},
        "vulnerabilities": {"count": 0, "scanned_packages": 4},
        "deployment": {"url": "https://d", "ok": True, "status": 200, "latency_ms": 120},
        "errors": []}


def snapshot(repo=REPO, findings=(), date="2026-11-27", ts="2026-11-27T02:30:00+00:00"):
    return build_snapshot(date, ts, [copy.deepcopy(repo)], list(findings))


def test_fingerprint_should_ignore_volatile_fields():
    later = copy.deepcopy(REPO)
    later["health"]["days_since_push"] = 3
    later["deployment"]["latency_ms"] = 999
    assert fingerprint(snapshot()) == fingerprint(snapshot(later, date="2026-11-28", ts="later"))


def test_fingerprint_should_change_when_observation_changes():
    failing = copy.deepcopy(REPO)
    failing["ci"]["conclusion"] = "failure"
    assert fingerprint(snapshot()) != fingerprint(snapshot(failing))


def test_changes_should_list_metric_deltas_and_finding_lifecycle():
    old = snapshot(findings=[Finding("demo", "no-ci", "medium", "t", "a")])
    new_repo = copy.deepcopy(REPO)
    new_repo["ci"]["conclusion"] = "failure"
    new = snapshot(new_repo, findings=[Finding("demo", "ci-failing", "high", "t", "a")])
    assert changes_since(old, new) == ["`demo`: ci.conclusion success → failure",
                                       "`demo`: new finding `ci-failing`", "`demo`: resolved `no-ci`"]


def test_changes_should_handle_first_and_unchanged_reports():
    assert "First report" in changes_since(None, snapshot())[0]
    assert changes_since(snapshot(), snapshot()) == ["No tracked metric changed."]


def test_markdown_should_render_summary_findings_and_notes():
    findings = [Finding("demo", "ci-failing", "high", "CI broken", "Fix it."),
                Finding("demo", "collection-error", "info", "tree: boom", "Re-check.", "observe")]
    md = render_markdown(snapshot(findings=findings), None)
    assert "| [demo](https://github.com/shro-2002/demo) | success | yes | 88.2% | 0 | up 120ms | 1/0 | 57 |" in md
    assert "- **high** `demo` CI broken. Fix it." in md
    assert "## Collection notes" in md and "No LLM was used" in md


def test_markdown_should_render_unknown_cells():
    md = render_markdown(snapshot({"repo": "x", "errors": ["gone"]}), None)
    assert "| [x]() | ? | no | – | ? | – | ?/? | ? |" in md
    assert "- None." in md


def test_write_then_load_should_round_trip_with_fingerprint(tmp_path):
    snap = snapshot()
    paths = write_report(tmp_path, snap, "# r\n")
    assert [p.relative_to(tmp_path).as_posix() for p in paths] == [
        "2026/11/2026-11-27.md", "2026/11/2026-11-27.json", "latest.json"]
    loaded = load_previous(tmp_path)
    assert loaded["fingerprint"] == fingerprint(snap)
    assert load_previous(tmp_path / "missing") is None


def test_summary_shows_distinct_advisories_when_available():
    aliased = copy.deepcopy(REPO)
    aliased["vulnerabilities"] = {"count": 110, "advisories": 68, "scanned_packages": 9}
    assert "| 68 |" in render_markdown(snapshot(aliased), None)


def test_fingerprint_includes_report_format_so_rendering_fixes_regenerate_once(monkeypatch):
    import lab.report as report
    before = fingerprint(snapshot())
    monkeypatch.setattr(report, "REPORT_FORMAT", report.REPORT_FORMAT + 1)
    assert fingerprint(snapshot()) != before
