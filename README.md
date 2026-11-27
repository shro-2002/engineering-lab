# engineering-lab

Automated daily engineering health checks for the public portfolio of [@shro-2002](https://github.com/shro-2002).

Every morning at 08:00 IST a GitHub Actions workflow inspects a selected set of my public repositories and records what it actually observes: CI status, tests, coverage, known dependency vulnerabilities, deployment availability and repository hygiene. It writes a dated report, commits it only when something changed, and proposes configuration-only pull requests that I review and merge myself.

No LLM is called. Every check is deterministic code against free public APIs.

Latest report: [`reports/latest.json`](reports/latest.json) · Daily reports: [`reports/`](reports/)

## Architecture

```mermaid
flowchart LR
    cron["GitHub Actions<br/>cron 02:30 UTC = 08:00 IST"] --> gate["Test gate<br/>pytest, coverage ≥85%"]
    gate --> guard["Scope guard<br/>owner = shro-2002, public, not fork"]
    guard --> collect["Collectors<br/>(read-only)"]
    collect -->|REST| gh["GitHub API<br/>repo, tree, community,<br/>Actions runs, PRs"]
    collect -->|querybatch| osv["OSV.dev<br/>advisories"]
    collect -->|GET| cc["Codecov public API<br/>coverage"]
    collect -->|HTTPS GET| site["Deployment URLs<br/>status + latency"]
    collect --> rules["Rules engine<br/>findings by severity"]
    rules --> fp{"Fingerprint<br/>changed?"}
    fp -->|yes| commit["Commit report<br/>as shro-2002"]
    fp -->|no| skip["No commit"]
    rules --> prs["Improvement planner<br/>config-only PRs, capped"]
    prs -->|MAINTENANCE_TOKEN| target["Target repos<br/>PR awaits human merge"]
    gate & collect & commit -.->|any failure| notify["Failure issue<br/>assigned to owner"]
```

| Module | Responsibility |
|---|---|
| [`lab/http.py`](lab/http.py) | stdlib HTTP client: retries on network errors, 429, 5xx and rate-limit 403s; exponential backoff; honours `Retry-After` and `X-RateLimit-Reset` |
| [`lab/github.py`](lab/github.py) | Thin GitHub REST wrapper (`404 → None`, any other non-2xx raises) |
| [`lab/guard.py`](lab/guard.py) | Hard scope boundary, checked against live metadata before any read |
| [`lab/collect.py`](lab/collect.py) | Per-repo metrics. One failing section is recorded as a collection note; it does not abort the repo |
| [`lab/vulns.py`](lab/vulns.py) | Parses `package-lock.json`, `requirements.txt` (`==` pins), `poetry.lock`, `uv.lock`; queries OSV.dev |
| [`lab/findings.py`](lab/findings.py) | Deterministic rules mapping metrics to findings (`high` / `medium` / `low` / `info`) |
| [`lab/report.py`](lab/report.py) | Snapshot, fingerprint, Markdown/JSON rendering, change log against the previous report |
| [`lab/improve.py`](lab/improve.py) | Plans and opens configuration-only PRs under an allowlist policy |
| [`lab/__main__.py`](lab/__main__.py) | Orchestration and exit codes |

## What gets measured

| Metric | Source | Notes |
|---|---|---|
| CI status | Latest completed Actions run on the default branch | `none` = no workflows |
| Tests present | Repository tree (`tests/`, `test_*.py`, `*.test.ts`, …) | Detects presence only; tests are not run |
| Coverage | Codecov public API | Only if the repo publishes coverage; otherwise `–` |
| Vulnerabilities | OSV.dev against pinned lockfile versions | `n/a` = nothing pinned to scan. Unpinned ranges are not guessed |
| Deployment | HTTPS GET of homepage / GitHub Pages / override | Status and latency; `http://` URLs ignored |
| Hygiene | Community profile, license, README, Dependabot, SECURITY.md, open issues/PRs, last push | |

## Guarantees

| Requirement | How it is enforced |
|---|---|
| Never touch employer-owned code | `guard.py` aborts the whole run (exit 3) if a configured repo is owned by an organisation, by another user, is private/internal, or is a fork. Repo names in config cannot contain an owner. Recommended token is fine-grained and limited to selected personal repos |
| No paid LLM calls | No LLM SDK or API anywhere; runtime is Python stdlib only (`dependencies = []`) |
| Reports reflect real observations | Every value comes from an API response. If more than half the repos fail to collect, the run fails instead of writing a misleading report (exit 1) |
| No duplicate or empty commits | A SHA-256 fingerprint of observations (timestamps, latency and day counters excluded) is compared with `reports/latest.json`. Unchanged = no files written = no commit. The commit step also checks `git diff --cached --quiet` |
| Human approval for application logic | The bot can only propose files in `ALLOWED_PR_PATHS` (`.github/dependabot.yml`); anything else raises `PolicyError`. It never merges and never pushes to another repo's default branch. Code, dependency and license fixes are reported as findings only |
| No PR spam | At most `max_per_run` PRs per run (default 1). A PR is never re-opened once one exists for the branch, open or closed, so a rejected proposal stays rejected |
| Commit attribution | Report commits use author `shro-2002 <96790181+shro-2002@users.noreply.github.com>`, the account's GitHub noreply address. It is tied to the account (contributions count) and keeps the personal email out of public history. Override with repo variables `COMMIT_AUTHOR_NAME` / `COMMIT_AUTHOR_EMAIL` |
| Least privilege | Workflow default `permissions: {}`; collection job gets `contents: write` for this repo only; notifier gets `issues: write` only; CI gets `contents: read`. Actions pinned to commit SHAs |
| Retries | HTTP layer retries (3×, backoff 2/4/8 s); `git push` retries 3× with rebase |
| Concurrency | `concurrency: daily-health`, queued not cancelled |
| Secrets | Only `GITHUB_TOKEN` (built in) and optional `MAINTENANCE_TOKEN`. Never logged; GitHub masks them |
| Failure notification | `notify-failure` job opens an `automation-failure` issue assigned to the owner (or comments on the open one). GitHub also emails the owner when a scheduled run fails |

## Run locally

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest                         # tests + coverage gate
GITHUB_TOKEN=$(gh auth token) python3 -m lab run --dry-run   # print today's report, write nothing
```

Exit codes: `0` ok, `1` collection failed or policy violation, `2` missing token, `3` scope violation.

## Deployment

1. **Create the repository and push**
   ```bash
   gh repo create shro-2002/engineering-lab --public --source . --push
   ```
2. **(Optional) Enable improvement PRs.** Without this secret the system still reports and lists planned PRs, but opens none.
   - Create a fine-grained PAT at <https://github.com/settings/personal-access-tokens/new>:
     resource owner `shro-2002`, *Only select repositories* (the repos in `config/config.toml`),
     permissions **Contents: Read and write**, **Pull requests: Read and write**, expiry ≤ 90 days.
   - Store it: `gh secret set MAINTENANCE_TOKEN -R shro-2002/engineering-lab`
3. **Verify before scheduling.** Run each and check the result in the Actions tab:
   ```bash
   gh workflow run daily-health -f dry_run=true            # collects, prints summary, writes nothing
   gh workflow run daily-health                            # writes and commits the first report
   gh workflow run daily-health                            # unchanged: must NOT commit
   gh workflow run daily-health -f simulate_failure=true   # must open an automation-failure issue
   ```
4. **Schedule.** `.github/workflows/daily-health.yml` runs on `cron: "30 2 * * *"` (08:00 IST). It was enabled only after the four checks above passed on 2026-11-27. GitHub may start scheduled runs several minutes late under load, and pauses scheduled workflows after 60 days without repository activity (report commits count as activity). To pause: `gh workflow disable daily-health`.

## Configuration

[`config/config.toml`](config/config.toml): `repos` (allowlist of bare repo names), `[deployments]` URL overrides, `[pull_requests] enabled / max_per_run`, `[thresholds] stale_days / max_error_ratio`.

## Limitations

- Tests are detected, not executed; coverage is only known for repos that publish it.
- Vulnerability scanning covers npm and PyPI lockfiles with exact pins (up to 10 manifests per repo, outside `node_modules`/`vendor`). Other ecosystems show `n/a`.
- Advisory counts include every OSV record for a package version, including low-severity ones; severity grading is a possible follow-up.
