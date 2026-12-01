# Architecture (Phase 2)

Phase 1 produced change-triggered health reports. Phase 2 adds a daily measurement series, sandboxed regression tests, rolling analytics, an 18:00 IST fallback and a static dashboard. Phase 1 boundaries (scope guard, report fingerprint deduplication, config-only PRs) are unchanged.

## Data flow

```mermaid
flowchart TB
    subgraph daily["daily-health.yml (08:00 IST cron · manual · called by fallback)"]
        plan["plan<br/>contents: read<br/>validate [[regression]] + live scope guard"] --> matrix
        subgraph matrix["regression (matrix, one job per allowlisted repo)<br/>permissions: {} · no secrets · persist-credentials: false"]
            co["checkout shro-2002/REPO"] --> rr["lab regression-run<br/>fixed recipe · argv only · scrubbed env · timeout"]
            rr --> art["artifact: counts / duration only"]
        end
        matrix --> health["health<br/>contents: write · concurrency: daily-health-write"]
        health --> col["collect 17 repos<br/>GitHub API · OSV · Codecov · SSRF-guarded probes ×3"]
        col --> obs["observations/DATE.json<br/>exclusive create: once per UTC day"]
        col --> rep["reports/ (only if fingerprint changed)"]
        obs --> ana["analytics/trends.json<br/>7/30/90 d windows + regressions"]
        obs & rep & ana --> commit["one commit as shro-2002 (noreply)<br/>skipped when nothing staged"]
    end
    fb["fallback.yml (18:00 IST)<br/>check: contents: read"] -->|"today's observation missing"| daily
    fb -->|present| stop["exit, no activity"]
    commit --> pages["GitHub Pages (deploy from main /)<br/>index.html + dashboard/*.js reads analytics/trends.json"]
    health -.->|failure| issue["automation-failure issue"]
```

## Storage layout

| Path | Written when | Content |
|---|---|---|
| `observations/YYYY/MM/YYYY-MM-DD.json` | First successful run of each UTC day (IST days before 2026-12-02) | Raw daily measurements, including failures |
| `observations/latest.json` | Same commit | Copy of the newest observation |
| `analytics/trends.json` | Same commit | Windows, regressions, `insufficient_data`, per-day series for charts |
| `reports/…` | Observations changed (Phase 1 fingerprint) | Human-readable report |

Observations and analytics are append-only by date. No history is rewritten.

## Trust boundaries

| Boundary | Threat | Control |
|---|---|---|
| Monitored repo code (regression jobs) | Malicious or buggy code exfiltrating secrets, writing to repos | Job has `permissions: {}`, receives no secrets, credentials not persisted. Commands are built from fixed recipes in this repo. Env scrubbed, temp `HOME`, timeout. The intended output is aggregate counts only, but code that escalates via `sudo` can also upload artifacts or write caches with the runner's runtime token (residual risk 2) |
| Regression artifacts → writer job | Tampered result inflating pass rate; one repo forging another's | Strict schema validation: known status, integer bounds, `passed + failed + errors + skipped == tests`. Anything else becomes `invalid-result`. Artifacts are not merged: a repo's result is read only from `regression-REPO/REPO.json` |
| Regression job → writer job via Actions cache | Test code obtaining the runner's runtime token and poisoning a dependency cache the writer restores | The writer job restores no cache and installs nothing. It runs only the stdlib `lab` package; the pytest gate runs in the read-only `plan` job |
| Repo `homepage` URLs (probes) | SSRF to cloud metadata, internal hosts, redirect tricks, DNS rebinding | https/443 only; all resolved IPs must be global; redirects re-validated per hop (max 5); connection pinned to the validated IP |
| External strings (API errors, URLs) | Markdown/HTML injection into reports and dashboard | `sanitize_text` (control chars stripped, Markdown-active characters escaped, 300-char cap); dashboard uses `textContent` only plus CSP `default-src 'self'` |
| Config (`config/config.toml`) | Typo pulling in an org or fork repo | Live scope guard aborts the run (Phase 1, unchanged) |
| Prompt injection | — | No LLM anywhere; monitored content is data |

## Permissions matrix

| Workflow / job | Permissions | Secrets |
|---|---|---|
| daily-health / plan (test gate + allowlist/scope check) | `contents: read` | — |
| daily-health / regression | `{}` | none |
| daily-health / health | `contents: write` | `MAINTENANCE_TOKEN` (optional, PRs only; not passed by fallback) |
| daily-health / notify-failure | `issues: write` | — |
| fallback / check | `contents: read` | — |
| fallback / retry (calls daily-health) | `contents: write`, `issues: write` (ceiling for called jobs) | none inherited |
| fallback / notify-failure | `issues: write` | — |
| ci / test | `contents: read` | — |

The scopes are the Phase 1 scopes (`contents: write`, `issues: write`). Repository access stays at the same 17 repos. GitHub Pages deploys from the branch, so no `pages: write` or `id-token: write` is needed.

## Sampling model and its limits

- Availability is sampled: 3 HTTPS probes per deployment per daily run, about 2 s apart, all from a GitHub-hosted runner in one region. It measures "reachable at check time", not real uptime, and it cannot see outages between runs.
- Latency is the client-observed time to response headers plus body read, including TLS handshake and runner network jitter.
- Test duration depends on shared-runner load. The regression threshold (1.5× and ≥5 s) is deliberately coarse.

## Security review (2026-11-27) and residual risks

An independent review before the first deploy found:

| Finding | Severity | Resolution |
|---|---|---|
| Untrusted regression code could poison the pip cache restored by the writer job (`contents: write`) | High | Fixed: no cache and no pip install in the writer job |
| `merge-multiple` let one repo's job overwrite another repo's result | Medium | Fixed: per-artifact directories, read by exact path |
| UTF-16 JUnit could bypass the DTD check | Low | Fixed: strict UTF-8 decode |
| Unbounded probe body could stall the job | Low | Fixed: 1 MB read cap |
| Blocked redirect dropped the whole deployment section | Low | Fixed: recorded as a failed sample |
| Fallback check failure was silent | Low | Fixed: fallback has its own `notify-failure` |
| DNS rebinding between validation and connect (post-push automated review) | Medium | Fixed: `_PinnedHTTPSConnection` connects to the exact validated IP; SNI and certificate checks still use the hostname |
| Background processes from test code could outlive their step and tamper with the upload | Medium | Mitigated for accidental leftovers only: commands run in a new session and the process group is killed. Deliberate escape (`setsid`, passwordless `sudo`) remains possible; see residual risk 2 |

Accepted residual risks:

1. Allowlisted repo code runs arbitrary code during `pip install` and pytest, on a disposable GitHub-hosted runner with no token scopes and no secrets. It could make outbound network requests or burn its 25-minute budget.
2. **Result forgery (medium).** GitHub-hosted runners give passwordless `sudo`, so a compromised allowlisted repo, or any package in its dependency tree, can become root in its regression job. From there it can (a) rewrite its own result before upload, and (b) read the runner's `ACTIONS_RUNTIME_TOKEN` to upload an artifact named `regression-<other repo>` first, so the real job's upload fails on the name clash and the forged one is read instead. It can also write Actions cache entries in the `main` scope; the only job that restores a cache is `ci` (read-only token, no secrets). It **cannot** write to any repository, read secrets, or reach the writer job except through validated integer/enum fields. Treat test metrics as self-reported. A regression job that fails or is missing is visible in the Actions UI, but it is not alerted on.
3. A process that calls `setsid` itself can still escape the process-group kill. It would only be able to tamper with its own repo's self-reported result (see 2).
4. `sanitize_text` neutralises Markdown links and HTML but not bare `@mentions` or `#123`. Sanitised text is only written to repository files, never to issues or PR bodies.
5. Availability and latency come from 3 samples per day from one region. They are a reachability signal, not an SLA measurement.
