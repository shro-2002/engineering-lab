"""Entry point: python -m lab run [--dry-run]."""

import argparse
import logging
import os
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from lab import improve
from lab.collect import collect_repo
from lab.findings import evaluate
from lab.github import GitHub
from lab.guard import ScopeError, validate_repo_names
from lab.report import build_snapshot, fingerprint, load_previous, render_markdown, write_report

REPORT_TZ = ZoneInfo("Asia/Kolkata")
DEFAULT_MAX_ERROR_RATIO = 0.5
log = logging.getLogger("lab")


class CollectionFailed(Exception):
    """Too many repositories failed to collect; a report would be misleading."""


def load_config(path: Path) -> dict:
    cfg = tomllib.loads(path.read_text())
    validate_repo_names(cfg["owner"], cfg["repos"])
    return cfg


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


def run(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        log.error("GITHUB_TOKEN is not set")
        return 2
    now = datetime.now(timezone.utc)
    date = args.date or now.astimezone(REPORT_TZ).date().isoformat()
    results = collect_all(cfg, GitHub(token), now)
    findings = evaluate(results, stale_days=cfg.get("thresholds", {}).get("stale_days", 180))
    snapshot = build_snapshot(date, now.isoformat(timespec="seconds"), results, findings)
    reports_dir = Path(args.reports_dir)
    previous = load_previous(reports_dir)
    markdown = render_markdown(snapshot, previous)
    changed = not previous or previous.get("fingerprint") != fingerprint(snapshot)

    if args.dry_run:
        print(markdown)
    elif changed:
        for path in write_report(reports_dir, snapshot, markdown):
            log.info("wrote %s", path)
    else:
        log.info("observations unchanged since %s; no report written", previous["date"])

    pr_cfg = cfg.get("pull_requests", {})
    write_token = os.environ.get("MAINTENANCE_TOKEN")
    enabled = bool(pr_cfg.get("enabled")) and not args.dry_run and bool(write_token)
    actions = improve.execute(GitHub(write_token) if write_token else None, cfg["owner"],
                              improve.plan(findings, results), enabled=enabled,
                              max_per_run=pr_cfg.get("max_per_run", 1))
    for a in actions:
        log.info("improvement %s: %s (%s)", a["repo"], a["action"], a["detail"])

    _emit("GITHUB_OUTPUT", f"changed={'true' if changed and not args.dry_run else 'false'}\ndate={date}\n")
    pr_lines = "".join(f"- `{a['repo']}` {a['action']}: {a['detail']}\n" for a in actions) or "- none\n"
    _emit("GITHUB_STEP_SUMMARY", f"{markdown}\n## Improvement PRs\n\n{pr_lines}")
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="lab")
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser("run", help="collect metrics, write report, propose improvements")
    run_p.add_argument("--config", default="config/config.toml")
    run_p.add_argument("--reports-dir", default="reports")
    run_p.add_argument("--date", help="override report date (YYYY-MM-DD)")
    run_p.add_argument("--dry-run", action="store_true", help="print report; write nothing; open no PRs")
    args = parser.parse_args(argv)
    try:
        return run(args)
    except ScopeError as err:
        log.error("scope violation, aborting: %s", err)
        return 3
    except (CollectionFailed, improve.PolicyError) as err:
        log.error("%s", err)
        return 1


if __name__ == "__main__":
    sys.exit(main())
