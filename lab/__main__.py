"""Entry point: python -m lab {run,check-today,regression-matrix,regression-run}."""

import argparse
import json
import logging
import os
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from lab import improve
from lab.analytics import build_trends
from lab.collect import collect_repo
from lab.findings import evaluate
from lab.github import GitHub
from lab.guard import ScopeError, assert_in_scope, validate_repo_names
from lab.observations import build_observation, has_observation, load_observations, load_test_results, \
    write_observation
from lab.regression import RegressionConfigError, parse_specs, run_regression
from lab.report import build_snapshot, fingerprint, load_previous, render_markdown, write_report

DEFAULT_MAX_ERROR_RATIO = 0.5
TRIGGERS = ("schedule", "fallback", "manual")
log = logging.getLogger("lab")


class CollectionFailed(Exception):
    """Too many repositories failed to collect; a report would be misleading."""


def load_config(path: Path) -> dict:
    cfg = tomllib.loads(path.read_text())
    validate_repo_names(cfg["owner"], cfg["repos"])
    parse_specs(cfg)  # reject a bad [[regression]] allowlist early
    return cfg


def today_utc(now: datetime) -> str:
    """Observation day key. UTC, because workflow commits are stamped UTC and the GitHub contribution
    graph dates them by that timestamp: one observation per UTC day = one commit per graph day,
    even when GitHub starts a scheduled run many hours late (observed: up to 14.5 h)."""
    return now.astimezone(timezone.utc).date().isoformat()


def _emit(name: str, text: str) -> None:
    target = os.environ.get(name)
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(text)


def collect_all(cfg: dict, gh: GitHub, now: datetime) -> list[dict]:
    overrides = cfg.get("deployments", {})
    results = []
    for name in cfg["repos"]:
        log.info("collecting %s/%s", cfg["owner"], name)
        results.append(collect_repo(gh, cfg["owner"], name, now=now, deploy_override=overrides.get(name)))
    failed = [r["repo"] for r in results if not r.get("health")]
    max_ratio = cfg.get("thresholds", {}).get("max_error_ratio", DEFAULT_MAX_ERROR_RATIO)
    if len(failed) > max_ratio * len(results):
        raise CollectionFailed(f"{len(failed)}/{len(results)} repositories failed to collect: {failed}")
    return results


def _write_report(args, snapshot: dict) -> tuple[bool, str]:
    reports_dir = Path(args.reports_dir)
    previous = load_previous(reports_dir)
    markdown = render_markdown(snapshot, previous)
    changed = not previous or previous.get("fingerprint") != fingerprint(snapshot)
    if args.dry_run:
        print(markdown)
        return False, markdown
    if changed:
        for path in write_report(reports_dir, snapshot, markdown):
            log.info("wrote %s", path)
    else:
        log.info("report unchanged since %s; no report written", previous["date"])
    return changed, markdown


def _write_observation(args, cfg: dict, results: list[dict], now: datetime, date: str) -> bool:
    """Record today's measurement once per UTC day, then refresh rolling analytics."""
    obs_dir = Path(args.observations_dir)
    if args.dry_run or has_observation(obs_dir, date):
        if not args.dry_run:
            log.info("observation for %s already recorded; not duplicating", date)
        return False
    specs = parse_specs(cfg)
    tests = load_test_results(Path(args.test_results) if args.test_results else None, [s.repo for s in specs])
    observation = build_observation(date=date, measured_at=now.isoformat(timespec="seconds"), results=results,
                                    tests=tests, trigger=args.trigger, run_id=os.environ.get("GITHUB_RUN_ID"))
    path = write_observation(obs_dir, observation)
    if path is None:
        return False
    log.info("wrote %s", path)
    trends = build_trends(load_observations(obs_dir), cfg["repos"], now.isoformat(timespec="seconds"))
    analytics_dir = Path(args.analytics_dir)
    analytics_dir.mkdir(parents=True, exist_ok=True)
    (analytics_dir / "trends.json").write_text(json.dumps(trends, indent=2, sort_keys=True) + "\n")
    log.info("regressions detected: %d", len(trends["regressions"]))
    return True


def _improvements(args, cfg: dict, findings: list, results: list[dict]) -> list[dict]:
    pr_cfg = cfg.get("pull_requests", {})
    write_token = os.environ.get("MAINTENANCE_TOKEN")
    enabled = bool(pr_cfg.get("enabled")) and not args.dry_run and bool(write_token)
    actions = improve.execute(GitHub(write_token) if write_token else None, cfg["owner"],
                              improve.plan(findings, results), enabled=enabled,
                              max_per_run=pr_cfg.get("max_per_run", 1))
    for a in actions:
        log.info("improvement %s: %s (%s)", a["repo"], a["action"], a["detail"])
    return actions


def run(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        log.error("GITHUB_TOKEN is not set")
        return 2
    now = datetime.now(timezone.utc)
    date = args.date or today_utc(now)
    results = collect_all(cfg, GitHub(token), now)
    findings = evaluate(results, stale_days=cfg.get("thresholds", {}).get("stale_days", 180))
    snapshot = build_snapshot(date, now.isoformat(timespec="seconds"), results, findings)
    report_written, markdown = _write_report(args, snapshot)
    observation_written = _write_observation(args, cfg, results, now, date)
    actions = _improvements(args, cfg, findings, results)
    flag = {True: "true", False: "false"}
    _emit("GITHUB_OUTPUT", f"changed={flag[report_written or observation_written]}\n"
                           f"report={flag[report_written]}\nobservation={flag[observation_written]}\ndate={date}\n")
    pr_lines = "".join(f"- `{a['repo']}` {a['action']}: {a['detail']}\n" for a in actions) or "- none\n"
    _emit("GITHUB_STEP_SUMMARY", f"{markdown}\n## Improvement PRs\n\n{pr_lines}")
    return 0


def check_today(args: argparse.Namespace) -> int:
    date = args.date or today_utc(datetime.now(timezone.utc))
    needed = not has_observation(Path(args.observations_dir), date)
    log.info("observation for %s %s", date, "MISSING: retry needed" if needed else "present: nothing to do")
    _emit("GITHUB_OUTPUT", f"needed={'true' if needed else 'false'}\ndate={date}\n")
    return 0


def regression_matrix(args: argparse.Namespace) -> int:
    """Emit the allowlisted repos as a job matrix, after re-checking scope against live metadata."""
    cfg = load_config(Path(args.config))
    gh = GitHub(os.environ.get("GITHUB_TOKEN"))
    specs = parse_specs(cfg)
    for spec in specs:
        meta = gh.get(f"/repos/{cfg['owner']}/{spec.repo}")
        if meta is None:
            raise ScopeError(f"{spec.repo}: not found")
        assert_in_scope(meta, cfg["owner"])
    matrix = json.dumps([{"repo": s.repo} for s in specs], separators=(",", ":"))
    log.info("regression matrix: %s", matrix)
    _emit("GITHUB_OUTPUT", f"matrix={matrix}\nowner={cfg['owner']}\n")
    return 0


def regression_run(args: argparse.Namespace) -> int:
    specs = {s.repo: s for s in parse_specs(load_config(Path(args.config)))}
    if args.repo not in specs:
        raise RegressionConfigError(f"{args.repo}: not in the [[regression]] allowlist")
    result = run_regression(specs[args.repo], Path(args.workdir).resolve())
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, sort_keys=True) + "\n")
    log.info("%s: %s (%d/%d passed in %ss)", args.repo, result["status"], result["passed"], result["tests"],
             result["duration_s"])
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lab")
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser("run", help="collect metrics, write report and daily observation")
    run_p.add_argument("--config", default="config/config.toml")
    run_p.add_argument("--reports-dir", default="reports")
    run_p.add_argument("--observations-dir", help="default: <reports-dir>/../observations")
    run_p.add_argument("--analytics-dir", help="default: <reports-dir>/../analytics")
    run_p.add_argument("--test-results", help="directory of regression result artifacts")
    run_p.add_argument("--trigger", choices=TRIGGERS, default="manual")
    run_p.add_argument("--date", help="override report date (YYYY-MM-DD)")
    run_p.add_argument("--dry-run", action="store_true", help="print report; write nothing; open no PRs")
    check_p = sub.add_parser("check-today", help="is today's (UTC) observation recorded?")
    check_p.add_argument("--observations-dir", default="observations")
    check_p.add_argument("--date")
    matrix_p = sub.add_parser("regression-matrix", help="emit allowlisted regression repos as a matrix")
    matrix_p.add_argument("--config", default="config/config.toml")
    reg_p = sub.add_parser("regression-run", help="run one allowlisted repo's tests")
    reg_p.add_argument("--config", default="config/config.toml")
    reg_p.add_argument("--repo", required=True)
    reg_p.add_argument("--workdir", required=True)
    reg_p.add_argument("--out", required=True)
    return parser


COMMANDS = {"run": run, "check-today": check_today, "regression-matrix": regression_matrix,
            "regression-run": regression_run}


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = _parser().parse_args(argv)
    if args.command == "run":
        base = Path(args.reports_dir).parent
        args.observations_dir = args.observations_dir or str(base / "observations")
        args.analytics_dir = args.analytics_dir or str(base / "analytics")
    try:
        return COMMANDS[args.command](args)
    except ScopeError as err:
        log.error("scope violation, aborting: %s", err)
        return 3
    except (CollectionFailed, improve.PolicyError, RegressionConfigError) as err:
        log.error("%s", err)
        return 1


if __name__ == "__main__":
    sys.exit(main())
