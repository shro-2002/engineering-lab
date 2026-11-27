# Phase 2 validation

Evidence for each acceptance criterion in [USER-STORIES.md](USER-STORIES.md), collected 2026-11-27.
T = automated test (`python -m pytest`), P = production evidence from GitHub Actions on `shro-2002/engineering-lab`.

## Automated tests

187 tests, 97.8% branch coverage (gate: 85%). They run in CI on every push and as the gate in the read-only `plan` job before each monitoring run.

| Suite | Covers |
|---|---|
| `test_netguard.py` | SSRF policy (schemes, ports, credentials, 11 non-public ranges incl. 169.254.169.254, mixed resolution, redirects, IP pinning), sanitising |
| `test_regression.py` | Allowlist parsing and injection attempts, fixed argv, scrubbed env, JUnit parsing (DTD and UTF-16 refusal), statuses, timeout budget. Integration: real pytest subprocess with a parent secret hidden; background-child kill |
| `test_observations.py` | Exclusive daily write, artifact validation (11 tamper cases), cross-repo forgery ignored |
| `test_analytics.py` | Windows, each regression rule with thresholds, insufficient data, gaps, failures counted |
| `test_cli.py` | Observation once per day, dry run, fallback check, matrix scope guard, misleading-report refusal. Integration: 3-day pipeline with same-day reruns |
| `test_static_security.py` | Workflow permissions and scopes, powerless regression job, SHA pinning, no expressions in shell, writer job has no cache or pip, no merged artifacts, dashboard has no HTML sinks and a CSP |
| Phase 1 suites | Unchanged behaviour (71 original tests still pass; only test harness injection added) |

## Production evidence

| # | Check | Run | Result |
|---|---|---|---|
| P1 | Fallback with no observation for today → retry | [46036936272](https://github.com/shro-2002/engineering-lab/actions/runs/46036936272) | `check` found today missing → called monitoring. 6 regression jobs ran with `permissions: {}`. Commit `ac1cb0c` added `observations/2026/11/2026-11-27.json` (`trigger: fallback`, 17 repos, `measured_at` 2026-11-27T16:52:40Z), `analytics/trends.json`, report |
| P2 | Attribution | commit `ac1cb0c` | Author `shro-2002 <96790181+shro-2002@users.noreply.github.com>`. GitHub API `author.login = shro-2002` |
| P3 | Fallback with observation present → no-op | [46037647344](https://github.com/shro-2002/engineering-lab/actions/runs/46037647344) | `observation for 2026-11-27 present: nothing to do`. `retry` skipped; no commit |
| P4 | Same-day manual monitoring → no duplicate | [46037721968](https://github.com/shro-2002/engineering-lab/actions/runs/46037721968) | Tests ran again (776 passing across 6 repos); `observation … already recorded; not duplicating`; report unchanged; no commit |
| P5 | Dashboard | <https://shro-2002.github.io/engineering-lab/> | Pages built from `main` /. Page, `trends.json`, `latest.json` and `app.js` return 200. Renders the table and charts; zero console errors (no CSP violations) |
| P6 | SSRF guard against real hosts | local, pinned connections | 3 real deployments OK; `expired.badssl.com` rejected (certificate still verified); `https://169.254.169.254/` blocked before connecting |

**Not yet observed:** the first *scheduled* trigger of each workflow. The crons are configured (`30 2 * * *`, `30 12 * * *`), but at the time of writing the next 08:00 IST run is 2026-11-28. On that day the 08:00 run should write the observation, and the 18:00 fallback should report "present: nothing to do".

## Criteria status

| ID | Status | Evidence |
|---|---|---|
| 1.1 | Met | P1; `test_should_record_one_observation_per_day_with_trends` |
| 1.2 | Met | P1 (`measured_at`, `run_id` 46036936272, `trigger`) |
| 1.3 | Met | P1 file contents; `test_build_observation_*` |
| 1.4 | Met | P3, P4; `test_write_is_exclusive_per_ist_day`, multi-day integration test |
| 1.5 | Met | Separate `observations/` dir; report fingerprint tests unchanged |
| 1.6 | Met | `test_should_refuse_misleading_report_when_most_repos_fail` (writes neither report nor observation) |
| 2.1 | Met | `plan` job live scope check (P1, P4); `test_regression_matrix_*` |
| 2.2 | Met | `test_parse_specs_rejects_unsafe_entries` (9 injection cases) |
| 2.3 | Met | `test_run_regression_passes_and_isolates_environment`, real-subprocess secret test |
| 2.4 | Met | `test_regression_job_is_powerless`; P1 jobs ran with empty permissions |
| 2.5 | Met | P1 observation `tests` blocks (counts, durations, commit SHAs) |
| 2.6 | Met | `test_validate_rejects_tampered_results`, `test_result_planted_in_another_repos_artifact_is_ignored` |
| 3.1 | Met | `trends.json` in P1; `test_windows_compute_*` |
| 3.2–3.4 | Met (logic) | Rule tests. In production all 18 applicable metrics currently report `insufficient_data` (1 day of history), as specified |
| 3.5 | Met | `test_short_history_is_flagged_insufficient_not_extrapolated`, `test_failed_test_measurements_count_as_failures_not_runs` |
| 4.1 | Configured | cron present; first scheduled fire pending (see above) |
| 4.2 | Met (manual trigger) | P1, P3; scheduled fire pending |
| 4.3 | Met | P2 |
| 4.4 | Met | P3, P4 (no commits); commit step exits when nothing is staged |
| 5.1–5.4 | Met | P5; `test_dashboard_never_uses_html_sinks_or_external_resources` |
| 6.1 | Met | `test_netguard.py`; P6 |
| 6.2 | Met | `test_sanitize_text_*` |
| 6.3 | Met | `test_no_workflow_requests_scopes_beyond_phase_one`; repo list unchanged (17) |
| 6.4 | Met | No LLM dependency (`dependencies = []`) |
