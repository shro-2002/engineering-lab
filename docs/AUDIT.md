# Production-readiness audit (Phase 2 freeze)

Date: 2026-11-27. Scope: the frozen Phase 2 system. No features or permissions were added.
Rule: fix only confirmed critical or high issues; document everything else.

## Verdict

**Ready for unattended daily operation.** No paid infrastructure is involved, and normal days need no manual steps. One high-severity accuracy issue was found and fixed. All other findings are medium or low and are documented below. The first *scheduled* 08:00 and 18:00 runs fall on 2026-11-28 and have not yet been observed.

## Findings

| # | Area | Finding | Severity | Disposition |
|---|---|---|---|---|
| A1 | Metrics accuracy | Reports counted raw OSV IDs. Alias IDs for the same flaw (PYSEC + GHSA) were double-counted, so the published report said 110 advisories for rewardshield while the dashboard said 68 (also rsna 62 vs 43, halflife 14 vs 7) | **High** | **Fixed**: reports and findings use distinct advisories. `REPORT_FORMAT = 2` is part of the fingerprint, so the next run regenerates the report once with corrected numbers. The 2026-11-27 report keeps its original numbers as a historical record |
| A2 | Regression isolation | Passwordless `sudo` on hosted runners lets regression-job code read the runtime token, forge results (its own or, by artifact-name squatting, another repo's), and write `main`-scope caches | Medium | Documented (residual risk 2). No repository write, no secrets. Impact limited to test-metric integrity and the read-only `ci` job |
| A3 | Process escape | The process-group kill stops accidental leftover processes only; `setsid`/`sudo` escape it | Medium | Docs corrected (previously described as "Fixed") |
| A4 | Docs accuracy | README diagram, least-privilege, concurrency, retries and secrets rows predated Phase 2 hardening; README step 2 still invited adding `MAINTENANCE_TOKEN` | Medium | Corrected |
| A5 | PR generation | `pull_requests.enabled` was `true`, so adding the secret would have activated PRs without the separate review you asked for | Medium | Set to `false` per owner instruction; a test asserts it |
| A6 | Dashboard | The 7d/30d/90d availability columns show identical values until history exceeds 7 days. The header states days of history, but the columns don't | Low | Documented (limitation L6) |
| A7 | Attribution | Observation days were keyed in IST while commits are stamped UTC, so runs crossing midnight IST were dated a different day on the contribution graph | Low → **Resolved by A10** |
| A8 | Recovery | A regression job that fails is recorded as `missing` in an observation that still commits, so the fallback does not retry tests, and nothing alerts | Low | Documented (by design: the observation is honest and the run is not re-done) |
| A10 | Attribution (post-freeze, owner-approved 2026-12-02) | GitHub started scheduled runs up to 14.5 h late. Combined with IST day keys, this left **2026-11-30 with no commit on the graph** although that day's observation existed | High | **Fixed**: observation days are UTC days (`today_utc`), the same calendar the commit timestamps use, so the first successful run in each UTC day commits once. Remaining limit: a UTC day in which GitHub runs neither workflow has no commit |
| A9 | CI cache | `ci.yml` restores a pip cache that a compromised regression job could seed after the existing entry is evicted (7 days without pushes) | Low | Documented under A2; the CI token is read-only and has no secrets |

## GitHub Actions usage and storage

Measured from production runs [46036936272](https://github.com/shro-2002/engineering-lab/actions/runs/46036936272) and [46037721968](https://github.com/shro-2002/engineering-lab/actions/runs/46037721968):

| Item | Per run | Per month (estimate) |
|---|---|---|
| daily-health (plan 22 s, 6 regressions 17–102 s, health 61–68 s) | ~5.7 min wall-clock job time; ~10 billed-equivalent min (per-job rounding) | ~300 min |
| fallback check when today's observation exists | 7 s (1 job) | ~30 min |
| pages-build-deployment after each daily commit | ~1 min | ~30 min |
| ci on code pushes | ~1 min | push-dependent |
| **Cost** | | **$0**: public repository, standard runners. Billing API for November: 42 min, $0.25 gross, **$0.00 net** |

| Storage | Current | Growth / bound |
|---|---|---|
| Regression artifacts | ~300 B each, 7-day retention | ~12 KB steady state |
| Pages artifacts | ~75 KB, GitHub-managed | negligible |
| Actions cache | 3.3 MB (ci pip cache) | 10 GB repo limit |
| Logs | 90-day retention (repo default) | GitHub-managed |
| `observations/` | 20 KB per day | ~7.3 MB per year |
| `analytics/trends.json` | 30 KB | bounded by the 90-day window (est. < 0.5 MB) |
| `reports/` | ~50 KB per changed day | change-driven |

API budget: about 200 GitHub REST calls per run against a 1,000/hour `GITHUB_TOKEN` limit. OSV and Codecov are free and keyless.

## Timeouts and concurrency

| Layer | Bound |
|---|---|
| HTTP calls | 20 s socket timeout, 3 retries (2/4/8 s backoff, `Retry-After` honoured, max 60 s wait) |
| Deployment probes | 15 s, no retry, 3 samples, 1 MB body cap |
| Regression subprocesses | One budget per repo: default 10 min, maximum 20 min; process group killed |
| Jobs | plan 5 min · regression 25 min · health 30 min · notify 5 min · fallback check 5 min · ci 10 min |
| Writer concurrency | `daily-health-write`, `cancel-in-progress: false`. GitHub keeps one pending run per group, so a third overlapping writer cancels the older pending one. Harmless: the remaining run records the day |

Worst case: in a total GitHub API outage the health job hits its 30-minute timeout, the failure issue is raised, and the 18:00 fallback retries.

## Partial-failure recovery

| Failure | What happens | Retried by fallback? |
|---|---|---|
| `plan` fails (PyPI down for the test gate, API down for the scope check) | No regression or writer jobs; failure issue raised | Yes |
| More than half of repos fail to collect | No observation, no report; job fails; issue raised | Yes |
| Some repos fail to collect (≤ half) | Observation written with explicit per-repo `errors` | No (honest partial record) |
| A regression job fails or times out | Result recorded as `missing` | No |
| Push fails after 3 attempts | Nothing reaches `main`; job fails; issue raised | Yes |
| 08:00 schedule dropped by GitHub | No observation by 18:00 | Yes |
| Both 08:00 and 18:00 dropped or failed | That day has no observation: a visible gap, never backfilled | — |
| Fallback `check` itself fails | Fallback's own `notify-failure` raises the issue | — |

## Contribution attribution

- 7 of 7 commits on `main` are authored as `shro-2002 <96790181+shro-2002@users.noreply.github.com>` and resolve to `author.login = shro-2002`.
- The GitHub contribution graph shows **7 contributions** to engineering-lab on 2026-11-27, matching the commit count.
- Commits are not GPG-signed (`verified: false`). This does not affect contribution counting.

## Scheduled execution reliability

- Crons are in UTC; IST has no daylight saving, so 02:30 / 12:30 UTC are always 08:00 / 18:00 IST. Both avoid the top of the hour, when GitHub's scheduler is most congested.
- GitHub documents that scheduled runs can be delayed, and occasionally dropped, under load. The fallback covers a dropped morning run.
- Public-repo schedules are disabled after 60 days without repository activity. Daily observation commits are activity; only 60 consecutive days of failure (each raising an issue) would trigger it.
- **Not yet observed:** the first scheduled fire of each workflow (2026-11-28).

## Dashboard accuracy

All values on the dashboard were recomputed independently from the raw observation: 7-day availability, latency p50/p95 (nearest rank), CI success rate, advisory counts and severity totals for all 17 repos. **0 mismatches.** The dashboard reads only `analytics/trends.json` and `observations/latest.json`, and shows missing measurements as gaps or "no data".

## Normal daily operation: manual steps and paid infrastructure

| Question | Answer |
|---|---|
| Paid infrastructure? | None. GitHub Actions and Pages on a public repo, OSV.dev and the Codecov public API, no LLM |
| Daily manual steps? | None |
| When a human is needed | (1) An `automation-failure` issue appears. (2) Dependabot opens update PRs for this repo's actions/pytest pins (review at leisure; pinned versions keep working meanwhile). (3) Eventually: GitHub retires a Node runtime used by a pinned action, which needs those Dependabot PRs merged. (4) Changing the repo allowlist. |
| `MAINTENANCE_TOKEN` | Not configured, and `pull_requests.enabled = false`. Keep it that way until `lab/improve.py` passes a separate security review |

## Remaining limitations

- **L1** Test metrics are self-reported by each allowlisted repo's own code (A2). Bounded and validated, not authenticated.
- **L2** Availability and latency come from 3 samples per day from one GitHub region. They show reachability at check time, not uptime.
- **L3** Only 6 Python repos run tests. JS/TS suites are detected, not run. Coverage only where a repo publishes it.
- **L4** Severity is OSV/GHSA's stated label. Advisories without a label are `UNKNOWN` (no local CVSS scoring).
- **L5** Regression rules need ≥3 recent and ≥7 baseline days. Until about 2026-12-04 / 2027-01-03 most report `insufficient_data`.
- **L6** 7/30/90-day columns coincide until the history is long enough (A6).
- **L7** A day with no successful run is a permanent gap; no backfill by design.
- **L8** Observation files before 2026-12-02 are IST days; from 2026-12-02 they are UTC days (A10). A UTC day with no successful run has no commit.
- **L9** Historical reports before `REPORT_FORMAT = 2` count raw advisory IDs (A1).
