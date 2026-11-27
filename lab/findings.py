"""Deterministic rules that turn observed metrics into actionable findings. No LLM involved."""

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# kind = "config": repo-configuration change the lab may propose as a PR.
# kind = "app":    touches application logic or dependencies; reported only, a human decides.
# kind = "observe": nothing to change in code; needs a human look.


@dataclass(frozen=True)
class Finding:
    repo: str
    rule: str
    severity: str
    title: str
    action: str
    kind: str = "app"

    def to_dict(self) -> dict:
        return asdict(self)


def _rules_for(r: dict, stale_days: int) -> list[Finding]:
    name, out = r["repo"], []
    health, ci = r.get("health") or {}, r.get("ci") or {}
    vulns, deploy, cov = r.get("vulnerabilities") or {}, r.get("deployment") or {}, r.get("coverage") or {}

    def add(rule, severity, title, action, kind="app"):
        out.append(Finding(name, rule, severity, title, action, kind))

    if ci.get("conclusion") in {"failure", "timed_out", "startup_failure"}:
        add("ci-failing", "high", f"Latest CI run on default branch: {ci['conclusion']} ({ci['workflow']})",
            f"Inspect {ci['run_url']} and fix the failing job.")
    if ci and not ci.get("has_workflows"):
        add("no-ci", "medium", "No GitHub Actions workflows", "Add a CI workflow that runs tests on push and PR.")
    if vulns.get("count"):
        pkgs = ", ".join(f"{v['package']}@{v['version']}" for v in vulns["vulnerable"][:5])
        # Distinct advisories (alias IDs such as PYSEC/GHSA for one flaw merged); raw ID count only as fallback.
        distinct = vulns.get("advisories", vulns["count"])
        add("vulnerable-dependencies", "high",
            f"{distinct} distinct known advisories across {len(vulns['vulnerable'])} pinned packages ({pkgs})",
            "Upgrade affected packages to patched versions and re-run tests.")
    if deploy.get("url") and deploy.get("ok") is False:
        add("deployment-down", "high", f"Deployment {deploy['url']} unhealthy (status {deploy['status']})",
            "Check hosting provider status and recent deploys.", "observe")
    if health and not health.get("license"):
        add("no-license", "medium", "No license detected",
            "Choose a license and add LICENSE (owner decision; not automated).", "observe")
    if health and not health.get("has_readme"):
        add("no-readme", "medium", "No README", "Add a README with purpose, setup and usage.")
    if health and not health.get("has_tests"):
        add("no-tests", "medium", "No test files detected", "Add automated tests for core behaviour.")
    if health.get("has_tests") and cov and cov.get("percent") is None:
        add("no-coverage-reporting", "low", "Tests exist but no published coverage",
            "Publish coverage (e.g. pytest-cov + Codecov) so it can be tracked.")
    if vulns.get("ecosystems") and health and not health.get("has_dependabot"):
        add("no-dependabot", "low", "No Dependabot configuration for detected ecosystems",
            "Add .github/dependabot.yml for automated dependency update PRs.", "config")
    if health.get("days_since_push", 0) > stale_days:
        add("stale", "info", f"No pushes for {health['days_since_push']} days",
            "Archive the repo or schedule maintenance.", "observe")
    for err in r.get("errors", []):
        add("collection-error", "info", f"Metric collection incomplete: {err}", "Re-check next run.", "observe")
    return out


def evaluate(results: list[dict], *, stale_days: int = 180) -> list[Finding]:
    findings = [f for r in results if not r.get("archived") for f in _rules_for(r, stale_days)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.repo, f.rule))
