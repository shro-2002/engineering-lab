# engineering-lab

Automated daily engineering health checks for the public portfolio of [@shro-2002](https://github.com/shro-2002).

Every morning at 08:00 IST a GitHub Actions workflow measures 17 of my public repositories: CI status, deployment availability and latency, known dependency advisories by severity, repository health, and (for six allowlisted repos) the actual test suites. It records one timestamped observation per day, keeps rolling 7/30/90-day trends with regression detection, writes a change-triggered report, and proposes configuration-only pull requests that I review and merge myself. An 18:00 IST fallback retries only if the morning measurement is missing.

No LLM is called. Every check is deterministic code against free public APIs.

**Dashboard:** <https://shro-2002.github.io/engineering-lab/> · Daily observations: [`observations/`](observations/) · Trends: [`analytics/trends.json`](analytics/trends.json) · Reports: [`reports/`](reports/)

Design docs: [architecture and trust boundaries](docs/ARCHITECTURE.md) · [user stories and acceptance criteria](docs/USER-STORIES.md) · [production validation](docs/VALIDATION.md) · [production-readiness audit](docs/AUDIT.md)

## Architecture

```mermaid
flowchart LR
    cron["daily-health<br/>08:00 IST cron · manual · fallback call"] --> plan["plan (contents: read)<br/>pytest gate · allowlist · live scope guard"]
    plan --> reg["regression ×6 (permissions: {})<br/>allowlisted pytest, counts only"]
    plan --> health["health (contents: write)<br/>stdlib only, no cache"]
    reg -->|validated artifacts| health
    health --> collect["Collectors (read-only)<br/>GitHub API · OSV.dev · Codecov · pinned HTTPS probes"]
    collect --> obs["observations/DATE.json<br/>once per IST day"]
    collect --> fp{"report fingerprint<br/>changed?"}
    fp -->|yes| rep["reports/"]
    obs --> trends["analytics/trends.json"]
    obs & rep & trends --> commit["one commit as shro-2002<br/>none if nothing staged"]
    fb["fallback 18:00 IST<br/>(contents: read check)"] -->|observation missing| cron
    commit --> pages["GitHub Pages dashboard"]
    plan & health -.->|failure| notify["automation-failure issue"]
```

Full data flow, trust boundaries and permissions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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
| [`lab/netguard.py`](lab/netguard.py) | SSRF policy for probes (https/443, public IPs only, every redirect re-checked); sanitising of external strings |
| [`lab/observations.py`](lab/observations.py) | One observation per IST day (exclusive create); strict validation of untrusted test-result artifacts |
| [`lab/regression.py`](lab/regression.py) | Allowlisted test execution: fixed recipes, argv only, scrubbed env, throwaway `HOME`, timeout, counts only |
| [`lab/analytics.py`](lab/analytics.py) | 7/30/90-day windows, regression rules, explicit `insufficient_data` |
| [`index.html`](index.html), [`dashboard/`](dashboard/) | Static GitHub Pages dashboard, no dependencies, CSP `'self'` |
| [`lab/__main__.py`](lab/__main__.py) | Orchestration and exit codes (`run`, `check-today`, `regression-matrix`, `regression-run`) |

## What gets measured

| Metric | Source | Notes |
|---|---|---|
| CI status | Latest completed Actions run on the default branch | `none` = no workflows |
| Tests present | Repository tree (`tests/`, `test_*.py`, `*.test.ts`, …) | Detects presence only; tests are not run |
| Coverage | Codecov public API | Only if the repo publishes coverage; otherwise `–` |
| Vulnerabilities | OSV.dev against pinned lockfile versions | `n/a` = nothing pinned to scan. Unpinned ranges are not guessed |
| Deployment | HTTPS GET of homepage / GitHub Pages / override | Status and latency; `http://` URLs ignored |
| Hygiene | Community profile, license, README, Dependabot, SECURITY.md, open issues/PRs, last push | |
| Advisory severity | OSV advisory records | Alias IDs (PYSEC/GHSA/CVE for one flaw) merged; GHSA `MODERATE` → `MEDIUM`; no stated severity → `UNKNOWN` |
| Regression tests | Allowlisted repos, run in a powerless job | Counts, pass rate, duration, install time, tested commit |
| Latency / availability | 3 guarded HTTPS probes per deployment | Every sample stored, failures included |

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
| Least privilege | Workflow default `permissions: {}`. `plan`, `fallback/check`, `ci`: `contents: read`. `regression`: `{}`. `health` (writer): `contents: write` for this repo only. Notifiers: `issues: write` only. No `pages`, `actions: write` or `id-token` scopes. Actions pinned to commit SHAs |
| Retries | GitHub/OSV/Codecov calls: 3 retries with backoff 2/4/8 s, honouring `Retry-After`. Deployment probes: no retries; 3 independent samples, every failure recorded. `git push`: 3 attempts with rebase. Whole-run retry: the 18:00 fallback |
| Concurrency | The writer job holds `concurrency: daily-health-write` (queue, never cancel a running writer). GitHub keeps at most one *pending* run per group, so if three writers overlap the middle one is cancelled; the other two cover the day |
| Secrets | Only `GITHUB_TOKEN` (built in). `MAINTENANCE_TOKEN` is intentionally **not configured**, and `pull_requests.enabled = false` until the PR path passes a separate security review |
| Failure notification | `notify-failure` job opens an `automation-failure` issue assigned to the owner (or comments on the open one). GitHub also emails the owner when a scheduled run fails |
| One observation per day | `open(path, "x")`: a second run on the same IST day cannot overwrite or duplicate it. The writer job holds a shared concurrency lock across 08:00, 18:00 and manual runs |
| Fallback retries only when needed | `fallback.yml` reads `main` with `contents: read`. It calls monitoring only if today's observation file is absent, and passes no secrets |
| Monitored code can't reach secrets | Regression jobs get no secrets, a token with no scopes, `persist-credentials: false` and a scrubbed env. Limit: hosted runners allow passwordless `sudo`, so code there can read the runner's artifact/cache token. It cannot write to any repository. Its results are validated but self-reported (see [ARCHITECTURE.md](docs/ARCHITECTURE.md) residual risks) |
| No SSRF | Probes refuse non-https, non-443, credentials in the URL, and any host resolving to loopback, private, link-local (incl. 169.254.169.254), CGNAT or reserved space, on every redirect hop; connections are pinned to the validated IP (no DNS rebinding) |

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
2. **Improvement PRs: disabled.** Do not create `MAINTENANCE_TOKEN` until the PR-generation path (`lab/improve.py`) has passed a separate security review. `config/config.toml` has `pull_requests.enabled = false`, and a test enforces it. Until then, runs only log the PRs they *would* open.
3. **Verify before scheduling.** Run each and check the result in the Actions tab:
   ```bash
   gh workflow run daily-health -f dry_run=true            # collects, prints summary, writes nothing
   gh workflow run daily-health                            # writes and commits the first report
   gh workflow run daily-health                            # unchanged: must NOT commit
   gh workflow run daily-health -f simulate_failure=true   # must open an automation-failure issue
   ```
4. **Schedule.** `.github/workflows/daily-health.yml` runs on `cron: "30 2 * * *"` (08:00 IST). It was enabled only after the four checks above passed on 2026-11-27. GitHub may start scheduled runs several minutes late under load, and pauses scheduled workflows after 60 days without repository activity (report commits count as activity). To pause: `gh workflow disable daily-health`.

5. **Fallback.** `.github/workflows/fallback.yml` runs at `cron: "30 12 * * *"` (18:00 IST). Test it with `gh workflow run fallback`.
6. **Dashboard.** Settings → Pages → *Deploy from a branch* → `main` / `/ (root)`, or
   `gh api -X POST repos/shro-2002/engineering-lab/pages -f "source[branch]=main" -f "source[path]=/"`.
   `.nojekyll` makes Pages serve the JSON files as-is.

## Configuration

[`config/config.toml`](config/config.toml): `repos` (allowlist of bare repo names), `[deployments]` URL overrides, `[[regression]]` test allowlist (recipe `requirements` or `pyproject-group`, optional `test_paths`, `timeout_minutes` ≤ 20), `[pull_requests] enabled / max_per_run`, `[thresholds] stale_days / max_error_ratio`.

## Limitations

- Test suites run only for the six allowlisted Python repos (pytest via JUnit XML). JavaScript/TypeScript suites are detected, not run. Coverage is only known for repos that publish it.
- Availability is 3 samples per day from one GitHub region. It shows "reachable at 08:00 IST", not real uptime.
- Regression rules need history (≥3 recent and ≥7 baseline days). Until then they report `insufficient_data` instead of guessing.
- Vulnerability scanning covers npm and PyPI lockfiles with exact pins (up to 10 manifests per repo, outside `node_modules`/`vendor`). Other ecosystems show `n/a`.
- Severity is the label OSV/GHSA states. CVSS vectors are not scored locally, so advisories without a label count as `UNKNOWN`.
- Test metrics are self-reported by each monitored repo's own code: bounded and validated, but not authenticated (see residual risks in [ARCHITECTURE.md](docs/ARCHITECTURE.md)).
