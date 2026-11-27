"""Allowlisted regression test execution for monitored repositories.

Commands are built only from RECIPES defined here; the monitored repository cannot choose them.
Every command runs as an argv list (never a shell) with a scrubbed environment, a throwaway HOME,
and one overall timeout. Only aggregate counts and timings leave this module; raw output is discarded.
"""

import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

RECIPES = frozenset({"requirements", "pyproject-group"})
ALLOWED_KEYS = frozenset({"repo", "install", "requirements", "constraints", "group", "test_paths", "timeout_minutes"})
SAFE_REL_PATH = re.compile(r"^(?![/-])(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$")
SAFE_GROUP = re.compile(r"^[A-Za-z0-9_-]{1,50}$")
DEFAULT_TIMEOUT_MIN = 10
MAX_TIMEOUT_MIN = 20
PINNED_PIP = "pip==26.3"  # needs >=25.1 for --group (PEP 735)
SAFE_SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"
MAX_JUNIT_BYTES = 20 * 1024 * 1024
PYTEST_NO_TESTS_EXIT = 5


class RegressionConfigError(ValueError):
    """A [[regression]] entry is not allowed."""


@dataclass(frozen=True)
class RegressionSpec:
    repo: str
    install: str
    requirements: str | None = None
    constraints: str | None = None
    group: str | None = None
    test_paths: tuple[str, ...] = ()
    timeout_s: int = DEFAULT_TIMEOUT_MIN * 60


def _safe_path(value, label: str, repo: str) -> str:
    if not isinstance(value, str) or not SAFE_REL_PATH.match(value):
        raise RegressionConfigError(f"{repo}: {label} must be a relative path without '..'")
    return value


def _parse_entry(entry: dict, repos: set[str]) -> RegressionSpec:
    repo = entry.get("repo")
    if repo not in repos:
        raise RegressionConfigError(f"{repo!r}: regression repo must also be listed in repos")
    if unknown := set(entry) - ALLOWED_KEYS:
        raise RegressionConfigError(f"{repo}: unknown keys {sorted(unknown)}")
    install = entry.get("install")
    if install not in RECIPES:
        raise RegressionConfigError(f"{repo}: install must be one of {sorted(RECIPES)}")
    minutes = entry.get("timeout_minutes", DEFAULT_TIMEOUT_MIN)
    if not isinstance(minutes, int) or not 1 <= minutes <= MAX_TIMEOUT_MIN:
        raise RegressionConfigError(f"{repo}: timeout_minutes must be 1..{MAX_TIMEOUT_MIN}")
    if install == "requirements":
        requirements = _safe_path(entry.get("requirements"), "requirements", repo)
        constraints = _safe_path(entry["constraints"], "constraints", repo) if "constraints" in entry else None
        group = None
    else:
        group = entry.get("group")
        if not isinstance(group, str) or not SAFE_GROUP.match(group):
            raise RegressionConfigError(f"{repo}: group must match {SAFE_GROUP.pattern}")
        requirements = constraints = None
    paths = tuple(_safe_path(p, "test_paths", repo) for p in entry.get("test_paths", []))
    return RegressionSpec(repo, install, requirements, constraints, group, paths, minutes * 60)


def parse_specs(cfg: dict) -> list[RegressionSpec]:
    specs = [_parse_entry(e, set(cfg["repos"])) for e in cfg.get("regression", [])]
    if len({s.repo for s in specs}) != len(specs):
        raise RegressionConfigError("a repository appears twice in [[regression]]")
    return specs


def install_commands(spec: RegressionSpec, python: str) -> list[list[str]]:
    pip = [python, "-m", "pip", "install", "--disable-pip-version-check", "-q"]
    if spec.install == "requirements":
        main = pip + ["-r", spec.requirements] + (["-c", spec.constraints] if spec.constraints else [])
    else:
        main = pip + ["-e", ".", "--group", spec.group]
    return [pip + [PINNED_PIP], main]


def pytest_command(spec: RegressionSpec, python: str, junit: Path) -> list[str]:
    return [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}", *spec.test_paths]


def scrubbed_env(venv_bin: str, home: str) -> dict:
    """Minimal environment: no GITHUB_*, ACTIONS_*, tokens or cloud credentials reach monitored code."""
    return {"PATH": f"{venv_bin}:{SAFE_SYSTEM_PATH}", "HOME": home, "TMPDIR": home, "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8", "CI": "true", "PYTHONDONTWRITEBYTECODE": "1", "PIP_NO_INPUT": "1"}


def parse_junit(path: Path) -> dict | None:
    """Sum pytest JUnit counts. Untrusted file: size-capped, DTD/entities refused, malformed -> None."""
    if not path.is_file() or path.stat().st_size > MAX_JUNIT_BYTES:
        return None
    try:
        text = path.read_bytes().decode("utf-8")  # strict: a UTF-16 file cannot smuggle a DTD past the check
    except UnicodeDecodeError:
        return None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        root = ET.fromstring(text.encode("utf-8"))
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        totals = {key: sum(int(s.get(attr, 0)) for s in suites)
                  for key, attr in (("tests", "tests"), ("failed", "failures"), ("errors", "errors"),
                                    ("skipped", "skipped"))}
    except (ET.ParseError, ValueError):
        return None
    totals["passed"] = totals["tests"] - totals["failed"] - totals["errors"] - totals["skipped"]
    return totals if totals["passed"] >= 0 and min(totals.values()) >= 0 else None


def _status(counts: dict | None, exit_code: int) -> str:
    if counts is None:
        return "no-results" if exit_code == PYTEST_NO_TESTS_EXIT else "error"
    if counts["failed"] or counts["errors"]:
        return "failed"
    return "passed" if counts["passed"] else "no-results"


def run_isolated(cmd: list[str], *, timeout: float, **kwargs) -> subprocess.CompletedProcess:
    """subprocess.run in a new session; afterwards the whole process group is killed, so a daemon
    started by monitored code cannot outlive its step and tamper with the result or upload."""
    proc = subprocess.Popen(cmd, start_new_session=True, **kwargs)
    try:
        returncode = proc.wait(timeout=timeout)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
    return subprocess.CompletedProcess(cmd, returncode)


class _Budget:
    def __init__(self, seconds: int, clock):
        self._deadline, self._clock = clock() + seconds, clock

    def remaining(self) -> float:
        left = self._deadline - self._clock()
        if left <= 0:
            raise subprocess.TimeoutExpired("budget", 0)
        return left


def run_regression(spec: RegressionSpec, workdir: Path, *, python: str = sys.executable, runner=None,
                   clock=time.monotonic, create_venv: bool = True) -> dict:
    result = {"repo": spec.repo, "status": "error", "tests": 0, "passed": 0, "failed": 0, "errors": 0,
              "skipped": 0, "duration_s": None, "install_duration_s": None, "commit": None}
    # git runs before any monitored code, with our own subprocess.run; monitored commands use run_isolated.
    git = (runner or subprocess.run)(["git", "rev-parse", "HEAD"], cwd=workdir, capture_output=True, text=True,
                                     timeout=30)
    runner = runner or run_isolated
    result["commit"] = git.stdout.strip() if git.returncode == 0 else None
    budget = _Budget(spec.timeout_s, clock)
    with tempfile.TemporaryDirectory(prefix="lab-regression-") as tmp:
        home, junit = Path(tmp, "home"), Path(tmp, "junit.xml")
        home.mkdir()
        venv_python = Path(tmp, "venv", "bin", "python")
        env = scrubbed_env(str(venv_python.parent), str(home))
        quiet = {"cwd": workdir, "env": env, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        try:
            start = clock()
            if create_venv:
                runner([python, "-m", "venv", str(venv_python.parents[1])], timeout=budget.remaining(), **quiet)
            py = str(venv_python) if create_venv else python
            for cmd in install_commands(spec, py):
                if runner(cmd, timeout=budget.remaining(), **quiet).returncode != 0:
                    return {**result, "status": "install-failed", "install_duration_s": round(clock() - start, 2)}
            result["install_duration_s"] = round(clock() - start, 2)
            start = clock()
            proc = runner(pytest_command(spec, py, junit), timeout=budget.remaining(), **quiet)
            result["duration_s"] = round(clock() - start, 2)
        except subprocess.TimeoutExpired:
            return {**result, "status": "timeout"}
        counts = parse_junit(junit)
        return {**result, **(counts or {}), "status": _status(counts, proc.returncode)}
