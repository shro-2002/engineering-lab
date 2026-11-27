"""Static guarantees on the workflows and dashboard (no YAML/JS toolchain needed)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
FORBIDDEN_SCOPES = re.compile(r"^\s+(pages|id-token|actions|packages|deployments|security-events|statuses|checks"
                              r"|pull-requests|attestations):\s*write", re.MULTILINE)


def jobs(text: str) -> dict[str, str]:
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


def test_every_workflow_defaults_to_no_permissions_and_every_job_declares_its_own():
    for path in WORKFLOWS.glob("*.yml"):
        text = path.read_text()
        if path.name == "ci.yml":
            assert "permissions:\n  contents: read" in text
            continue
        assert "\npermissions: {}\n" in text, path.name
        for name, job in jobs(text).items():
            assert "    permissions:" in job, f"{path.name}:{name} lacks explicit permissions"


def test_no_workflow_requests_scopes_beyond_phase_one():
    for path in WORKFLOWS.glob("*.yml"):
        assert not FORBIDDEN_SCOPES.search(path.read_text()), path.name


def test_regression_job_is_powerless():
    job = jobs((WORKFLOWS / "daily-health.yml").read_text())["regression"]
    assert "permissions: {}" in job
    assert job.count("persist-credentials: false") == 2
    assert "secrets." not in job


def test_fallback_does_not_inherit_secrets_and_only_checks_with_read():
    text = (WORKFLOWS / "fallback.yml").read_text()
    assert "secrets: inherit" not in text
    assert 'cron: "30 12 * * *"' in text
    assert "contents: read" in jobs(text)["check"]


def test_actions_are_pinned_to_full_commit_shas():
    for path in WORKFLOWS.glob("*.yml"):
        for ref in re.findall(r"uses: ([^\s]+)", path.read_text()):
            if ref.startswith("./"):
                continue
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"{path.name}: {ref} not SHA-pinned"


def test_no_github_expression_is_interpolated_into_shell():
    for path in WORKFLOWS.glob("*.yml"):
        for block in re.findall(r"run: \|\n((?:\s{10,}.*\n)+)|run: (.*)", path.read_text()):
            assert "${{" not in "".join(block), f"{path.name}: expression inside run:"


def test_dashboard_never_uses_html_sinks_or_external_resources():
    js = (ROOT / "dashboard" / "app.js").read_text()
    code = "\n".join(line for line in js.splitlines() if not line.strip().startswith("//"))
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in code, sink
    html = (ROOT / "index.html").read_text()
    assert "Content-Security-Policy" in html and "default-src 'self'" in html
    assert not re.search(r'(src|href)="https?://', html.split("<footer>")[0])


def test_writer_job_runs_no_third_party_code_and_restores_no_cache():
    job = jobs((WORKFLOWS / "daily-health.yml").read_text())["health"]
    job = "\n".join(line for line in job.splitlines() if not line.strip().startswith("#"))
    assert "cache:" not in job and "pip install" not in job and "actions/cache" not in job


def test_artifacts_are_not_merged_across_repos():
    assert "merge-multiple" not in (WORKFLOWS / "daily-health.yml").read_text()


def test_fallback_failure_is_not_silent():
    assert "notify-failure" in jobs((WORKFLOWS / "fallback.yml").read_text())


def test_pr_generation_stays_disabled_pending_security_review():
    import tomllib
    cfg = tomllib.loads((ROOT / "config" / "config.toml").read_text())
    assert cfg["pull_requests"]["enabled"] is False
