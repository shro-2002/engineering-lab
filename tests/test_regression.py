import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from lab.regression import PINNED_PIP, RegressionConfigError, RegressionSpec, install_commands, parse_junit, \
    parse_specs, pytest_command, run_regression, scrubbed_env

JUNIT = """<?xml version="1.0"?><testsuites><testsuite name="pytest" tests="{t}" failures="{f}" errors="{e}"
skipped="{s}" time="1.0"></testsuite></testsuites>"""


def cfg(*entries):
    return {"repos": ["a", "b"], "regression": list(entries)}


def test_parse_specs_accepts_both_recipes():
    specs = parse_specs(cfg({"repo": "a", "install": "requirements", "requirements": "req/dev.txt",
                             "constraints": "c.txt", "test_paths": ["tests/unit"], "timeout_minutes": 5},
                            {"repo": "b", "install": "pyproject-group", "group": "dev"}))
    assert specs[0] == RegressionSpec("a", "requirements", "req/dev.txt", "c.txt", None, ("tests/unit",), 300)
    assert specs[1].group == "dev" and specs[1].timeout_s == 600


@pytest.mark.parametrize("entry, message", [
    ({"repo": "zzz", "install": "requirements", "requirements": "r.txt"}, "also be listed"),
    ({"repo": "a", "install": "make test"}, "install must be"),
    ({"repo": "a", "install": "requirements", "requirements": "../../etc/passwd"}, "relative path"),
    ({"repo": "a", "install": "requirements", "requirements": "/abs.txt"}, "relative path"),
    ({"repo": "a", "install": "requirements", "requirements": "r.txt; rm -rf /"}, "relative path"),
    ({"repo": "a", "install": "pyproject-group", "group": "dev --index-url http://evil"}, "group must"),
    ({"repo": "a", "install": "requirements", "requirements": "r.txt", "command": "bash x"}, "unknown keys"),
    ({"repo": "a", "install": "requirements", "requirements": "r.txt", "timeout_minutes": 999}, "timeout"),
    ({"repo": "a", "install": "requirements", "requirements": "r.txt", "test_paths": ["-k", "x"]}, "relative"),
])
def test_parse_specs_rejects_unsafe_entries(entry, message):
    with pytest.raises(RegressionConfigError, match=message):
        parse_specs(cfg(entry))


def test_parse_specs_rejects_duplicates():
    entry = {"repo": "a", "install": "pyproject-group", "group": "dev"}
    with pytest.raises(RegressionConfigError, match="twice"):
        parse_specs(cfg(entry, entry))


def test_commands_are_fixed_argv_lists():
    req = RegressionSpec("a", "requirements", "r.txt", "c.txt")
    assert install_commands(req, "py") == [
        ["py", "-m", "pip", "install", "--disable-pip-version-check", "-q", PINNED_PIP],
        ["py", "-m", "pip", "install", "--disable-pip-version-check", "-q", "-r", "r.txt", "-c", "c.txt"]]
    grp = RegressionSpec("b", "pyproject-group", group="dev", test_paths=("tests",))
    assert install_commands(grp, "py")[1][-4:] == ["-e", ".", "--group", "dev"]
    assert pytest_command(grp, "py", "/tmp/j.xml") == ["py", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                                                       "--junitxml=/tmp/j.xml", "tests"]


def test_scrubbed_env_contains_no_ambient_secrets(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_secret")
    env = scrubbed_env("/v/bin", "/h")
    assert set(env) == {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "CI", "PYTHONDONTWRITEBYTECODE", "PIP_NO_INPUT"}
    assert "ghs_secret" not in "".join(env.values())


@pytest.mark.parametrize("xml, expected", [
    (JUNIT.format(t=10, f=1, e=1, s=2), {"tests": 10, "failed": 1, "errors": 1, "skipped": 2, "passed": 6}),
    ('<testsuite tests="3" failures="0" errors="0" skipped="0"/>',
     {"tests": 3, "failed": 0, "errors": 0, "skipped": 0, "passed": 3}),
    ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><testsuite tests="1"/>', None),
    ("<testsuite tests='x'/>", None),
    ("not xml at all", None),
    ('<testsuite tests="1" failures="5"/>', None),
])
def test_parse_junit(tmp_path, xml, expected):
    path = tmp_path / "j.xml"
    path.write_text(xml)
    assert parse_junit(path) == expected


def test_parse_junit_missing_file(tmp_path):
    assert parse_junit(tmp_path / "none.xml") is None


class FakeRunner:
    """Scripted subprocess.run; writes JUnit when pytest is invoked."""

    def __init__(self, install_rc=0, test_xml=None, test_rc=0, timeout_on=None):
        self.install_rc, self.test_xml, self.test_rc, self.timeout_on = install_rc, test_xml, test_rc, timeout_on
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if cmd[0] == "git":
            return SimpleNamespace(returncode=0, stdout="b" * 40 + "\n")
        if self.timeout_on and self.timeout_on in cmd:
            raise subprocess.TimeoutExpired(cmd, 1)
        if "pytest" in cmd:
            if self.test_xml:
                junit = next(a for a in cmd if a.startswith("--junitxml=")).split("=", 1)[1]
                with open(junit, "w") as fh:
                    fh.write(self.test_xml)
            return SimpleNamespace(returncode=self.test_rc)
        return SimpleNamespace(returncode=self.install_rc)


SPEC = RegressionSpec("a", "requirements", "r.txt")


def test_run_regression_passes_and_isolates_environment(tmp_path):
    runner = FakeRunner(test_xml=JUNIT.format(t=4, f=0, e=0, s=0))
    r = run_regression(SPEC, tmp_path, python="py", runner=runner)
    assert (r["status"], r["tests"], r["passed"], r["commit"]) == ("passed", 4, 4, "b" * 40)
    for cmd, kwargs in runner.calls[1:]:
        assert isinstance(cmd, list) and "shell" not in kwargs
        assert kwargs["env"]["HOME"] != os.environ.get("HOME") and "GITHUB_TOKEN" not in kwargs["env"]
        assert kwargs["stdout"] is subprocess.DEVNULL and kwargs["timeout"] > 0


@pytest.mark.parametrize("runner, status", [
    (FakeRunner(install_rc=1), "install-failed"),
    (FakeRunner(timeout_on="pytest"), "timeout"),
    (FakeRunner(test_xml=JUNIT.format(t=4, f=2, e=0, s=0), test_rc=1), "failed"),
    (FakeRunner(test_rc=5), "no-results"),
    (FakeRunner(test_rc=2), "error"),
    (FakeRunner(test_xml=JUNIT.format(t=2, f=0, e=0, s=2)), "no-results"),
])
def test_run_regression_statuses(tmp_path, runner, status):
    assert run_regression(SPEC, tmp_path, python="py", runner=runner)["status"] == status


def test_run_regression_times_out_when_budget_exhausted(tmp_path):
    ticks = iter([0, 0, 0, 10_000, 10_000, 10_000])
    r = run_regression(RegressionSpec("a", "requirements", "r.txt", timeout_s=60), tmp_path, python="py",
                       runner=FakeRunner(), clock=lambda: next(ticks))
    assert r["status"] == "timeout"


@pytest.mark.integration
def test_run_regression_real_subprocess_counts_and_hides_secrets(tmp_path, monkeypatch):
    """Integration: real pytest subprocess on a throwaway repo; parent secrets must not be visible."""
    monkeypatch.setenv("SUPER_SECRET_TOKEN", "leak-me")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "test_demo.py").write_text(
        "import os\n"
        "def test_ok():\n    assert 1 + 1 == 2\n"
        "def test_no_secret():\n    assert 'SUPER_SECRET_TOKEN' not in os.environ\n"
        "def test_fails():\n    assert False\n")
    r = run_regression(SPEC, tmp_path, python=sys.executable, create_venv=False,
                       runner=lambda cmd, **kw: (subprocess.run(cmd, **kw) if "pip" not in cmd
                                                 else SimpleNamespace(returncode=0)))
    assert (r["status"], r["tests"], r["passed"], r["failed"]) == ("failed", 3, 2, 1)
    assert r["duration_s"] > 0


def test_parse_junit_refuses_utf16_smuggled_dtd(tmp_path):
    path = tmp_path / "j.xml"
    path.write_bytes('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x><testsuite tests="1"/>'.encode("utf-16"))
    assert parse_junit(path) is None


@pytest.mark.integration
def test_run_isolated_kills_background_children(tmp_path):
    """A process left running in the background by monitored code must not survive the step."""
    from lab.regression import run_isolated
    marker = tmp_path / "survivor"
    script = f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', " \
             f"\"import time; time.sleep(1.5); open(r'{marker}', 'w').write('alive')\"])"
    assert run_isolated([sys.executable, "-c", script], timeout=30).returncode == 0
    import time
    time.sleep(2.5)
    assert not marker.exists()


def test_run_isolated_propagates_timeout():
    from lab.regression import run_isolated
    with pytest.raises(subprocess.TimeoutExpired):
        run_isolated([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)
