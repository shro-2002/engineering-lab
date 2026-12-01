# Phase 2 user stories and acceptance criteria

Written before implementation. Every criterion is checkable by a test (T), by production evidence (P), or both.
Status is updated in [VALIDATION.md](VALIDATION.md) after verification.

## US-1 Daily observations

*As the portfolio owner, I want one real, timestamped measurement of every approved repository per day, so that I have a trustworthy time series.*

| ID | Acceptance criterion | Check |
|---|---|---|
| 1.1 | Each successful monitoring run writes `observations/YYYY/MM/YYYY-MM-DD.json` covering all 17 configured repositories. | T, P |
| 1.2 | Each observation stores `measured_at` (UTC ISO-8601, taken when measurements ran), the workflow `run_id`, and the `trigger` (`schedule`, `fallback`, `manual`). | T, P |
| 1.3 | Per repo it records: deployment probe samples (status, latency, error), CI conclusion, advisory count by severity, health fields, and regression test results when allowlisted. | T |
| 1.4 | At most one observation exists per UTC calendar day (IST until 2026-12-02; see AUDIT A10). A second run the same day writes no observation file and creates no observation commit. Enforced by an exclusive create (`open(..., "x")`), not only an existence check. | T, P |
| 1.5 | Observations live in `observations/`, separate from change-triggered `reports/`. Report deduplication (fingerprint) is unchanged. | T |
| 1.6 | If more than half the repositories fail to collect, no observation is written and the run fails, so the 18:00 fallback retries. | T |

## US-2 Regression testing

*As the owner, I want my own test suites run daily under a strict allowlist, so that I see test counts, pass rates and duration over time.*

| ID | Acceptance criterion | Check |
|---|---|---|
| 2.1 | Only repositories listed in `[[regression]]` in `config/config.toml` run tests. Each entry must also be in `repos`, and it passes the live scope guard (owner, public, not a fork) before its test job starts. | T, P |
| 2.2 | Install and test commands come from a fixed set of recipes in engineering-lab code (`requirements`, `pyproject-group`). Nothing from the monitored repo can choose the command. Paths are validated as relative and free of `..`. | T |
| 2.3 | Commands run as argv lists (no shell), with a wall-clock timeout, a scrubbed environment (no `GITHUB_*`, `ACTIONS_*` or tokens), and a throwaway `HOME`. | T |
| 2.4 | Test jobs run with `permissions: {}`, no secrets, and `persist-credentials: false`. | P (workflow review) |
| 2.5 | The result records `tests`, `passed`, `failed`, `errors`, `skipped`, `pass_rate`, `duration_s`, `install_duration_s`, `commit`, and a `status` from a fixed vocabulary. Raw test output is never stored. | T |
| 2.6 | The writer job validates result artifacts strictly (types, bounds, known status). An invalid or missing artifact is recorded as `invalid-result` or `missing`, never as a pass. | T |

## US-3 Historical analytics

*As the owner, I want rolling trends and regression alerts, so that deterioration is visible early.*

| ID | Acceptance criterion | Check |
|---|---|---|
| 3.1 | `analytics/trends.json` holds 7-, 30- and 90-day windows per repo: availability, latency p50/p95, CI success rate, advisory delta, test pass rate, median test duration, days observed, measurement failures. | T |
| 3.2 | Latency regression: the 7-day median is more than 1.5× **and** at least 100 ms above the baseline median (days 8–37). Needs ≥3 recent and ≥7 baseline days. | T |
| 3.3 | Availability deterioration: 7-day availability is more than 5 percentage points below the baseline window, with minimum sample counts. | T |
| 3.4 | Test regressions: pass rate below the previous run, or duration more than 1.5× (and ≥5 s) the prior median. Plus CI broke (success → failure) and advisory count rising week over week. | T |
| 3.5 | When data is insufficient the metric is listed under `insufficient_data`. No value is extrapolated or invented. Failed measurements count as failures, not as missing or successful. | T |

## US-4 Contribution reliability

*As the owner, I want reliable daily runs with correct attribution and no artificial activity.*

| ID | Acceptance criterion | Check |
|---|---|---|
| 4.1 | Monitoring runs on `cron: "30 2 * * *"` (08:00 IST). | P |
| 4.2 | A fallback workflow runs on `cron: "30 12 * * *"` (18:00 IST). It reads `main` and retries monitoring only if today's (UTC) observation is absent. | T, P |
| 4.3 | Commits are authored by `shro-2002 <96790181+shro-2002@users.noreply.github.com>`, and GitHub links them to the account (`author.login == shro-2002`). | P |
| 4.4 | No empty commits: the commit step exits when nothing is staged. A commit happens only when a new observation or a changed report exists. | T, P |

## US-5 Dashboard

*As the owner and visitors, I want a free static dashboard of health and trends.*

| ID | Acceptance criterion | Check |
|---|---|---|
| 5.1 | GitHub Pages serves `index.html` from `main` at the root. No build step, no external scripts, fonts or CDNs. | P |
| 5.2 | Shows per repo: health, CI status, deployment availability and latency trend, advisories by severity, test benchmark history, and active regressions. | P |
| 5.3 | All data is rendered with `textContent` or SVG attributes, never `innerHTML`. A CSP meta tag restricts to `'self'`. | T (static check), P |
| 5.4 | Missing or failed measurements are shown as such (gaps, "no data"), never interpolated. | P |

## US-6 Security

| ID | Acceptance criterion | Check |
|---|---|---|
| 6.1 | Deployment probes accept only `https` on port 443 to hosts that resolve exclusively to public addresses. Every redirect hop is re-validated. Loopback, private, link-local (incl. 169.254.169.254) and reserved ranges are blocked. | T |
| 6.2 | External strings stored in reports or observations are sanitised: control characters stripped, Markdown-active characters neutralised, length capped. | T |
| 6.3 | No workflow gains a permission scope beyond Phase 1's (`contents: write`, `issues: write`; `pages`, `actions: write`, `id-token` are not used). Repository access is unchanged: same 17 repos. | P (workflow review) |
| 6.4 | No LLM, so no prompt-injection surface. Monitored content is treated as data only. | Review |
