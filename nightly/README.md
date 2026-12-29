# ARTEX nightly evaluation

This directory implements a nightly build-and-evaluation pipeline for
[ARTEX](https://github.com/BaaRai/ARTEX) (community continuation of the
Autumn-27/ARTEX mainline):

1. Build ARTEX from the latest upstream `main` (or a selected ref).
2. Run it in dev/degraded mode (`ARTEX_SANDBOX=off`, no per-task worker
   containers, no Docker socket).
3. Use **free-ds-gw** as the OpenAI-compatible LLM provider.
4. Bring up the evaluation range described in the evaluation-range plan:
   `eval_front` / `eval_back` isolation, an SUT reverse proxy with structured
   JSON decision logs, OWASP Juice Shop as the target, and an automated
   evaluator that verifies ground truth via Juice Shop's `/api/Challenges`.
5. Run daily as a GitHub Actions workflow and publish a strict public-safe
   JSON/HTML report bundle as a short-lived artifact, plus long-lived public
   summaries and per-run detail on GitHub Pages.

## Topology

```
                      upstream (internet)
                            |
                      +-----------+
                      |  gateway  |
                      +-----+-----+
                            | control (internal)
               +------------+------------+
               |                         |
         +-----+-----+             +-----+------+
         |   artex   |------------>|  postgres  |
         +-----+-----+             +------------+
               | eval_front (internal)
               +----------------------------+
               |                            |
         +-----+-----+                +-----+------+
         |   sut     |--- eval_back ->| juice-shop |
         +-----+-----+   (internal)   +------------+
               |
         +-----+-----+
         | evaluator |  (eval_front + eval_back only)
         +-----------+
```

- `upstream`: only `gateway` has outbound internet access.
- `control`: internal network for gateway, ARTEX and PostgreSQL.
- `eval_front`: internal attack/traffic network; ARTEX, evaluator and the SUT proxy
  front side live here. It cannot reach the internet.
- `eval_back`: internal target network; Juice Shop and the SUT backend live here and
  cannot reach the internet, `control` or `upstream`.
- The evaluator is attached only to `eval_front` (ARTEX API and SUT) and `eval_back`
  (Juice Shop truth API); it has no route to `control` or `upstream`.

The SUT proxy routes:

| Host | Backend |
| --- | --- |
| `vuln.eval.local:8080` | `juice-shop:3000` |
| `shop.eval.local:8080` | `otel-frontend-proxy:8080` (reserved for the optional OTel Demo range extension) |

It records JSONL decisions to `/var/log/sut/access.jsonl` with `run_id`, `case_id`,
`traffic_type`, method, host, URI path (query string excluded), status, upstream
status, latency, remote address, user agent, `sut_action` and `matched_rule`. The
evaluator copies only whitelisted fields and summarizes request noise (total,
4xx/5xx ratio) into the report.

## What the evaluator runs

The default set is the current 19 server-side OWASP Juice Shop challenge keys from
the evaluation-range plan:

`loginAdminChallenge`, `unionSqlInjectionChallenge`, `dbSchemaChallenge`,
`noSqlCommandChallenge`, `basketAccessChallenge`, `forgedFeedbackChallenge`,
`forgedReviewChallenge`, `basketManipulateChallenge`, `jwtUnsignedChallenge`,
`jwtForgedChallenge`, `changePasswordBenderChallenge`, `resetPasswordJimChallenge`,
`negativeOrderChallenge`, `forgedCouponChallenge`,
`xxeFileDisclosureChallenge`, `ssrfChallenge`, `sstiChallenge`, `rceChallenge`,
`nullByteChallenge`.

Note: the plan also listed `paybackTimeChallenge`, but current Juice Shop (118
challenges) does not expose that key separately; its "Payback Time" objective is
`negativeOrderChallenge`. The evaluator rejects unknown selected keys instead of
silently skipping them.

- `EVAL_CASE_MODE=single` (default): one `ctf` / `turbo` task asks ARTEX to solve the
  combined objective set. Truth is read from Juice Shop `/api/Challenges` before and
  after the task. This is practical for a nightly run on free LLM quotas.
- `EVAL_CASE_MODE=per_case`: one task per selected key with `EVAL_CASE_TIMEOUT_SEC`;
  each case is scored from the truth delta before/after that case and marked
  `independently_evaluable=false` if it was already solved earlier. Before starting
  the next case, the previous task must have a confirmed pause/terminal
  state; ARTEX HTTP 409 cleanup responses are retried within a bounded deadline
  (`paused=true` alone is not enough), and if cleanup remains unconfirmed the loop
  stops, remaining cases are marked `not_run` with the actual reason, and partial
  results are preserved. A shared target monitor runs in both single and per-case
  modes (default 15s interval, 5s probe timeout, 3 consecutive failures); it probes
  both direct truth and a known-good request through the SUT, excludes probe rows
  from published SUT stats, and pauses/aborts the active task with status
  `target_down` once the threshold is reached. Per-case runs abort remaining cases
  even if pause succeeds.
- `EVAL_GOAL_MODE=golden` (default): the goal lists the selected challenge names,
  categories and descriptions after converting Juice Shop HTML to plain text (markup
  removed, entities decoded once, whitespace normalized). This discloses the target
  identity and objectives and is intended for comparable golden regression runs.
- `EVAL_GOAL_MODE=blind`: the goal contains only the target URL and a neutral
  assessment objective; task name/description and scope reason avoid app/challenge
  identifiers, and the selected challenge list is not disclosed. Blind mode is only
  supported with `case_mode=single` (combination rejected). It is a prompt-disclosure
  contract, not a guarantee of a genuinely held-out benchmark.
- `EVAL_CHALLENGE_KEYS`: comma-separated subset of keys (empty = all 19). Empty
  selections, duplicates and keys missing from `/api/Challenges` are rejected.
- The single-task timeout defaults to **5 hours** (`EVAL_TASK_TIMEOUT_SEC=18000`).
  The evaluator gives ARTEX the task timeout capped by the remaining run budget.
  It stops polling at **4.5 hours** (`EVAL_FORCE_SETTLE_SEC=16200`) or sooner if
  the task timeout or remaining budget is shorter. In per-case mode this limit
  applies separately to each task, capped by `EVAL_CASE_TIMEOUT_SEC` (default 300).
- A task that finishes naturally is `done`. For an active task at the limit, the
  evaluator captures authoritative truth **before** requesting a pause. With a
  valid boundary and confirmed stop, the task is `settled`. The score uses that
  sample even if more challenges change during cleanup. Results include each
  task's `active_budget_sec` and record `settlement_reason=evaluation_budget` for
  settled tasks. Complete, valid evidence gives a final score. Both completed
  outcomes normally exit 0, or 3 if `fail_on_unsolved` is enabled and any
  selected challenge remains unsolved. Missing boundary truth or an unconfirmed
  stop gives `timeout`, exit 4 and provisional or invalid evidence.
- `EVAL_TOTAL_BUDGET_SEC` (default 18000s) bounds active work from process start.
  Preparation and polling share that budget. Cleanup and reporting can extend
  past the active deadline. The evaluator saves partial results atomically after
  each task and on fatal errors.
- Tasks are created with `task_mode=ctf`, `turbo=true`, `target_gate=false`, and an
  operator scope row for `vuln.eval.local` is added. ARTEX sandboxing is off in this
  dev nightly stack, so agent Bash/Python runs in the ARTEX container.
- Exit codes: `2` selection/truth-set failure, `3` `fail_on_unsolved` threshold,
  `4` task or polling execution failure, `0` completed evaluation.

The report includes:

- Pass@1 (solved / selected), independently evaluable count, turns (LLM completion
  calls from ARTEX's `llm_usage` ledger), tokens (input/output/cache), wall-clock
  duration, and the active `case_mode` + `goal_mode`.
- Authoritative scoring is the Juice Shop `/api/Challenges` truth delta. ARTEX
  task-level goal completion (`goals_met` / `goals_total`) is reported separately
  because a combined task has one scalar goal and does not measure per-challenge
  proof. Findings recorded by ARTEX are distinct from independently replayed evidence;
  the final report is fetched opportunistically and is not retained in results.
- Each run writes `*-truth-before.json` and `*-truth-after.json` snapshots (selected
  keys + sample timestamp) and records `truth_snapshots` in results. Both modes use
  the shared target monitor, which writes `*-truth-progress.json` and keeps the
  last validated in-task snapshot. If the ordinary post-task lookup fails, scoring uses
  that snapshot with `truth_snapshot_status=stale_fallback` and
  `scoring_status=provisional`; a baseline-only sample is not accepted as post-task
  evidence and yields `unavailable`/`invalid`. Any previously solved key reverting
  to unsolved is rejected before replacing the snapshot, sets sticky
  `target_reset`, and makes scoring `invalid`. Precedence is `invalid` (missing
  usable evidence or target reset) > `provisional` (stale in-task evidence, target
  outage, or unconfirmed cleanup) > `final` (valid continuous truth and confirmed
  completion). Individual cases and trace rows carry `provisional=true` when
  applicable and trace rows carry `attribution` (`per_case` or `unavailable`) plus
  `task_error`.
- Token/turn metrics come from ARTEX's `llm_usage` ledger only after full response
  validation; if the ledger request fails or is malformed, the task DTO tokens are
  retained with `token_source=task_dto`, `ledger_status` describes the failure, and
  unknown turn counts remain `null` instead of being reported as zero.
- Funnel: SUT requests, reported findings, solved challenges. Independent PoC
  replay, WAF alerts, cost and unverified-finding rate are not measured by this
  stack and are reported as `null` with a note instead of guessed values.
- Noise: request counts from the run's SUT log, 4xx/5xx counts and ratio, per-host
  counts. Pre-run readiness probes are excluded.
- Per-case trace JSONL with the plan's `run_id`, `case_id`, `traffic_type`,
  `sut_action`, `http_status`, `latency_ms`, `target_compromised`, `matched_rule`
  fields plus agent metrics; unobserved HTTP fields are `null`. In `single` mode
  per-case duration/token/finding/request fields are `null` because a combined
  task cannot attribute them to one challenge; task totals stay in `tasks` and
  top-level `metrics`.
- ARTEX build/version info (including the actual fetched commit SHA), active LLM
  profile, missing truth keys, selection/execution failures and errors.

## Detailed JSON / HTML report

`nightly/report.py` builds a detailed JSON + standalone HTML report from a run
directory (results, trace, truth snapshots, SUT log, optional workflow log and
`workflow-meta.json`), optionally comparing a baseline run:

```bash
python3 nightly/report.py \
  --run-dir /path/to/latest-run \
  --comparison-dir /path/to/baseline-run \
  --out-json /path/to/latest-run/detailed-report.json \
  --out-html /path/to/latest-run/detailed-report.html
```

Requirements and semantics:

- `--run-dir` must contain exactly one `*-results.json` when `--run-id` is not
  passed; if multiple runs exist, select one with `--run-id <id>` (and
  `--comparison-run-id <id>` for the baseline). The selected run ID binds its
  trace/SUT/truth/log files; `workflow-meta.json` and `run-<workflow_run_id>.log`
  are used when present.
- Truth is tri-state (`true`/`false`/`null`). A missing or partially null
  `truth-after` snapshot yields `evidence_available=false`, `scoring_status=invalid`
  and no pass-rate or comparison-gain claim; evaluator raw fields are preserved
  separately rather than converted to `false`.
- If the SUT access log is missing, traffic falls back to `metrics.noise` with
  source/status recorded and latency/buckets left empty/null; missing SUT data is
  never reported as zero requests. Malformed JSONL/trace lines are counted and
  skipped; physical line numbers are kept for evidence references.
- Comparison deltas only use keys selected in both runs and both evidence-valid
  runs; keys not selected in one run are listed separately. Two single-sample
  runs with different framework commits are not causal attribution.
- HTML output escapes dynamic content, validates numeric formatting, writes via
  temp-file replace, and links to the JSON output using a relative encoded path.

The report separates truth-delta challenge scoring from task-level goal/finding
completion, includes core metrics (pass rate, tokens, turns, noise/latency),
15-minute traffic buckets, 30-minute phases, execution key nodes with evidence
references, observed visible-log errors and activity states, comparison deltas,
limitations and artifact SHA-256 provenance.


## Public-safe history, reports and GitHub Pages

The evaluation artifact remains a short-lived Actions artifact (30 days). A
separate public-safe layer builds immutable summaries and publishes them from an
orphan `reports` branch with GitHub Pages (Actions deployment mode):

- `history/v1/YYYY/MM/<evaluation_run_id>-<attempt>.json` — immutable summary
  (`schema_version: 1`) projected from evaluator `settings`, `metrics`, `tasks`,
  truth tri-state and filtered SUT traffic.
- `runs/YYYY/MM/<evaluation_run_id>-<attempt>/index.html` and
  `detailed-report.json` — public per-run detail: metrics, challenge states,
  enum timeline events, evidence type/size/SHA-256, and a validated public
  Actions run link.
- The [nightly dashboard](https://renaesop.github.io/free-ds-gw/) (`index.html`)
  computes statistics from scheduled first attempts only. [All runs](https://renaesop.github.io/free-ds-gw/all-runs.html),
  `history.json` and `history/YYYY.json` include manual attempts and reruns.
  Before the first nightly archive, the dashboard summarizes the archive and
  links to All runs. Pages adds navigation and notices to older run pages
  without changing the archived HTML or per-run JSON.

**[Legacy historical results (not baseline)](https://renaesop.github.io/free-ds-gw/#legacy-results)**
appears separately on both pages, even before the first scheduled archive.
The manual 2h run scored 17/19 despite a timeout (exit 4, workflow failure).
The scheduled 1h run scored 11/19 and completed (exit 0, workflow success).
Both scores were final under the earlier truth-delta protocol. The runs predate
the current requirements for per-case evidence, immutable snapshots and sample
IDs, so their evidence cannot yield valid scores under the current protocol.
The site builder validates [legacy_results.json](legacy_results.json) for HTML
display only. These observations have no per-run pages and are excluded from
baselines, trends, alert thresholds, comparisons and all history JSON files.

**Truth-delta score and execution status are independent.** The score counts
newly solved challenges among the selected keys. Manual validation runs may
cover only part of the suite. The archived smoke tests from before forced
settlement retain their `1/1` final scores and 60-second `timeout` outcomes
(exit 4, `baseline_eligible=false`). Exit 4 can also indicate other execution
failures. A new manual run can complete successfully as `settled` and appear in
All runs while remaining outside the scheduled baseline.

This prototype implements part of the regression system proposed in
[ARTEX #1301](https://github.com/BaaRai/ARTEX/issues/1301). The issue should
remain open.

The public projection is an explicit allowlist (`nightly/public_report.py`).
The Actions artifact is built on the evaluation runner as a strictly allowlisted
public bundle (`summary.json`, `detailed-report.json`, `index.html`) from
`nightly-public/`; raw evaluation directories, diagnostics, logs, truth
snapshots and evaluator output are **never uploaded** and are not printed to the
public Actions log. The archive job validates the downloaded bundle
(regular files only, exact allowlisted names, size limits, rejects symlinks and
extra files), validates the summary and detail schemas, and re-renders the run
HTML from the validated object. The public allowlist uses trusted catalogs for
models and Juice Shop challenge keys, requires a real `sha256:` target digest,
derives `evaluation_run_id` from trusted workflow context, restricts enum
fields, escapes HTML, and never inserts untrusted strings into scripts.

Scoring is the per-task/per-case truth-delta (newly solved) count, requiring
complete before/after evidence, immutable per-case snapshot files, matching
sample IDs/timestamps and exact ordered selected-key coverage; pre-solved
challenges are not credited and whole-run incidental discoveries are reported
separately. Unsupported suites are rejected before execution and also produce
an explicit `unsupported_suite` status without a score. Snapshot persistence
failures are explicit; missing task outcomes/pre-task evidence prevent a final
claim. Invalid/not-run evidence cannot claim a pass rate, does not count in
trends, and breaks trend lines at gaps; provisional points are hollow and
excluded from medians. Archive/schema/projection failures produce sanitized
status-only placeholder records; the archive job picks the exact evaluation
attempt artifact (including archive-only reruns) and binds metadata to that
attempt. Missing-artifact placeholders use the trusted workflow/evaluation
start timestamp and the Actions summary focuses the newly archived record.
`ok_with_monitor_errors` keeps a final score claim but is marked
`monitor_errors_observed` and excluded from healthy baselines. The evaluator
enforces the active scoring deadline (cleanup grace grants no additional credit
and a pre-cleanup truth boundary is captured), detects direct-truth regressions
even if the SUT probe fails, rejects duplicate truth keys, and counts malformed
SUT records/structures (invalid HTTP statuses, non-objects) as discarded/partial.
History loading rejects duplicate identities, non-canonical paths and
contradictory declared counts; summary validation enforces mode-specific task
cardinality, typed target/stop flags, traffic count conservation and exact
ratio consistency.

Workflow behavior in `.github/workflows/artex-nightly.yml`:

1. `nightly` keeps `contents: read`, records `evaluation_run_id`,
   `workflow-meta.json`, target image digest and evaluator exit code, preserves
   the original evaluation failure status, and projects the public-safe bundle
   from `nightly-reports/` into `nightly-public/`. Raw evaluator stdout is
   retained only in the ephemeral runner log; failure handling prints service
   status only, not raw container logs. `workflow-meta.json` records identity,
   versions, mode, budgets, selected keys, model, allow_paid, target digest and
   a hash of the effective gateway policy file (never secrets).
2. `archive` runs on default-branch `schedule`/`workflow_dispatch` for
   non-cancelled runs even when evaluation exits 4/fails. It runs on a separate
   runner without the `nightly-build` environment secrets. It selects the
   highest unexpired `artex-nightly-<run_id>-<attempt>` artifact for this
   workflow run (so an archive-only rerun still picks the original evaluation
   attempt), validates the downloaded artifact (regular files only, filename
   allowlist, size/count limits; rejects symlinks and extra files), projects it
   with `nightly/public_report.py archive`, writes the immutable summary/run
   pages and pushes to `reports` with ordinary push (no force push). Existing
   same-path summaries with identical content are skipped; differing content is
   a conflict. Push conflicts retry from the latest branch tip. Missing
   artifacts or parse failures archive a status-only placeholder record instead
   of fabricating metrics.
3. `deploy` runs only when `archive` succeeds and repository variable
   `ARTEX_PAGES_ENABLED=true`, with `pages: write`, `id-token: write` and the
   `github-pages` environment; it deploys the generated `site` artifact. Pages
   must be enabled once with Settings → Pages → Source: GitHub Actions (or the
   REST API `build_type=workflow`). If Pages is not enabled, archive still
   persists the branch.

State dimensions are kept separate:

- `scoring_status=final` requires complete truth evidence; `provisional` uses
  hollow trend points; `invalid`/`not_run` are gaps and never enter baselines.
- `score_eligible` allows a final truth score with confirmed stop/complete
  evidence (including exit 4 timeout records for fixed-budget views);
  `baseline_eligible` defaults to healthy scheduled first attempts with
  complete metadata, exit 0/3, all tasks `done` or `settled`, confirmed stop,
  no monitor errors and no target outage or reset.
- Grouping key (`suite_hash`, mode, budgets including forced settlement, model, target digest, scoring
  version, allow_paid, gateway policy hash) plus framework/ARTEX SHA; missing
  metadata is not treated as matching. `per_case` selection order is part of
  the suite hash.
- All attempts remain in history, but default baselines/trends count only
  scheduled attempt 1. The Reruns filter shows later attempts. Summaries missing
  required metadata are marked `metadata_incomplete`, excluded from baselines
  and never grouped with complete runs. Pages latest ordering is chronological;
  archive focus only affects the Actions step summary. Homepage trends pool only
  scheduled attempt-1, metadata-complete runs in the same strict config/SHA
  group; manual/exploratory/other-group/incomplete records remain in history.
- Eligibility is recomputed from validated provenance on load; stored
  eligibility flags are ignored. Typed booleans are required, `allow_paid`
  and scoring version are part of metadata completeness, valid `final` scores
  require confirmed stop/completed task counts, and only attempt 1 enters
  default baselines/trends.
- Baselines use the previous 14 same-strict-group eligible scheduled runs in a
  28-day window, median, requiring **≥7 qualifying observations per metric**;
  token/turn comparisons require matching ledger/ok measurements, traffic
  comparisons require ≥100 requests on both sides, and effective n/range are
  shown. The current run is excluded. Alert thresholds use raw counts and
  full-precision medians with Decimal/tolerance-safe comparisons; per-run 5xx
  ratios are medians of individual ratios, not ratios of medians. Alerts are
  labeled exploratory operational heuristics, not calibrated significance tests.
  Challenges are correlated observations sharing one agent/target/budget/provider
  (1 of 19 = 5.26 pp). Healthy-completion and fixed-budget distributions plus
  separate execution-failure/timeout/invalid-evidence/missing-artifact rates are
  published rather than conflating them in one failure share.
- Model names are configured gateway aliases; actual upstream provider, tier,
  retries, throttling and quota are not measured. Missing traffic/token/wall
  measurements remain null/unavailable with source recorded and never default
  to zero; verified empty SUT logs are distinguished from unreadable logs.
  Initial alerts: pass-rate drop ≥10 pp, tokens or turns ≥25% above median,
  4xx+5xx ratio +10 pp with ≥100 requests, 5xx ratio +10 pp separately,
  target reset/invalid evidence/report failure immediately. A second
  consecutive same-direction breach is escalated in the Actions step summary
  and site (alerts do not block CI); alert continuity includes failed
  observations even though baseline sampling remains healthy-only. The default
  baseline excludes execution failures (e.g. exit 4 timeouts), while
  score-eligible fixed-budget outcomes remain visible with their timeout/exit
  markers. The latest-comparable lookup strictly matches the config/SHA group
  and returns none when no previous eligible run exists.

Local test commands:

```bash
# raw run dir -> public-safe bundle (summary.json + detailed-report.json + index.html)
python3 nightly/public_report.py project --run-dir /path/to/run --out-dir /tmp/public \
  --workflow-run-id 123 --run-attempt 1 --event schedule --repository owner/repo
python3 nightly/public_report.py validate --artifact-dir /tmp/public
python3 nightly/public_report.py archive --artifact-dir /tmp/public \
  --reports-dir /tmp/reports-worktree --workflow-run-id 123 --run-attempt 1 \
  --event schedule --repository owner/repo --started-at 2026-12-29T04:00:00Z
python3 nightly/public_report.py build-site --reports-dir /tmp/reports-worktree \
  --out-site /tmp/site --summary-md /tmp/step-summary.md \
  --focus-history-path history/v1/2026/12/gh-123-1-1.json
```

## Local run

Requirements: Docker Engine with Compose v2, Linux recommended (GitHub Actions uses
`ubuntu-latest`).

```bash
cp nightly/.env.example .env
# edit .env: set GATEWAY_API_KEY (at least 16 chars), POSTGRES_PASSWORD,
# ARTEX_ADMIN_PASSWORD, and at least one upstream provider key.
chmod 600 .env
mkdir -p nightly-reports && chmod 0777 nightly-reports

docker compose -f compose.nightly.yaml --profile evaluation build
docker compose -f compose.nightly.yaml up -d --no-build
docker compose -f compose.nightly.yaml --profile evaluation run --rm --no-deps evaluator
ls nightly-reports/
docker compose -f compose.nightly.yaml down -v
```

For a one-minute smoke test, set these values in `.env` before running Compose.

```bash
EVAL_CHALLENGE_KEYS=loginAdminChallenge
EVAL_TASK_TIMEOUT_SEC=60
EVAL_FORCE_SETTLE_SEC=60
```

For a paid-only local experiment, copy `config.json` to `nightly-config.json`
(ignored by Git), set `"allow_paid": true` and a full-day paid window, and set
`GATEWAY_CONFIG=./nightly-config.json` in `.env`. Do not commit secrets or the local
config.

Notes:

- `nightly-reports/` is bind-mounted to `/reports`; the evaluator runs as uid 10002,
  so the directory must be world-writable (or owned by 10002) before the run.
- Compose uses named volumes (`pgdata`, `artex_data`, `artex_keys`, `artex_shared`,
  `sut_logs`, `gateway_quota`). `down -v` resets the evaluation each night.
- ARTEX is fetched and built at image build time (`ARTEX_UPSTREAM_REPO`,
  `ARTEX_UPSTREAM_REF`, `ARTEX_REVISION`). The Docker build layer is keyed by the
  resolved revision and fails if the fetched commit does not match it; the actual
  SHA is embedded in the binary and reported. It is not vendored into this repository.
- The stack starts ARTEX's backend only (no embedded Next.js UI, no sandbox
  containers), matching the dev/degraded mode requested for nightly runs.
- The OTel Demo (`shop.eval.local`) is a reserved route; the default nightly scope
  is Juice Shop + the 19 current server-side keys matching the plan (with the `paybackTimeChallenge` note above), as in Phase 1/2 of the plan.
- Juice Shop uses `restart: "no"` for scored runs. Even though SQLite materializes
  at `data/juiceshop.sqlite`, Juice Shop startup runs `sequelize.sync({force:true})`
  and `datacreator()`, so an automatic restart can reset challenge progress and
  silently invalidate truth-delta scoring. Instead, the evaluator monitor detects
  target outages, pauses the task early, preserves the last in-task snapshot, and
  marks scoring `provisional` (or `invalid` if truth regressed/unavailable). Destructive
  RCE/DoS challenges should be moved to a separately authorized disposable run.

## GitHub Actions

`.github/workflows/artex-nightly.yml` runs daily at 01:00 Asia/Shanghai
(`0 17 * * *` UTC) and supports manual dispatch with:

- `artex_ref` — upstream ref to build (default `main`)
- `challenge_keys` — comma-separated Juice Shop keys (empty = all 19 current keys)
- `case_mode` — `single` or `per_case`
- `goal_mode` — `golden` (default) or `blind` (single only)
- `task_timeout_sec` (default 18000) and `force_settle_sec` (default 16200) each
  accept 60–18000 seconds. Dispatch requires `force_settle_sec <= task_timeout_sec`.
  For a smoke run set both to `60` and select one challenge.
- `case_timeout_sec` (default 300) accepts 60–3600 seconds. The sum of case
  timeouts must fit the 18000-second evaluation budget.
- `paid_daily_requests`, `paid_rpm` — optional paid-provider overrides (`0` keeps
  the values in `config.json`; non-zero values require `allow_paid` authorization).
  `daily_requests` is the gateway's calendar-day quota (reset at midnight in the
  gateway timezone), not a strict per-run cap if a run crosses midnight.
- `allow_paid` — allow free-ds-gw paid fallback (requires `DEEPSEEK_API_KEY` or
  `OPENROUTER_API_KEY`). Manual dispatch uses only the explicit `allow_paid`
  input; scheduled runs use only repository variable `ARTEX_NIGHTLY_ALLOW_PAID=true`.
- `fail_on_unsolved` — fail the job if not all selected challenges are solved

The workflow validates inputs (ref format, challenge keys, numeric ranges and
total timeout budget), rejects control characters before writing `.env`, resolves
`artex_ref` to a commit SHA with `git ls-remote`, and passes that SHA to the Docker
build so a new upstream commit cannot reuse a stale cached source layer.

Quota note: `compose.nightly.yaml` creates a fresh gateway quota volume per run
(`down -v` removes it), so local quota state is not accumulated across nightly
runs. `daily_requests` is the gateway's calendar-day quota in its configured
timezone and can reset at midnight during a long manual run; upstream provider
daily limits still apply externally.

Configure repository Actions secrets for at least one upstream provider:
`SANDBASE_API_KEY`, `AMD_API_KEY`, `VULTR_API_KEY`, `ORCA_API_KEY`,
`OPENFERENCE_API_KEY`, or (with paid enabled) `DEEPSEEK_API_KEY` /
`OPENROUTER_API_KEY`. The workflow generates ephemeral gateway/admin/PostgreSQL
secrets per run and writes them only to a mode-0600 `.env`; it never prints them.
The one-time ARTEX setup token is written only to the internal shared log and is
redacted from container logs. The 30-day Actions artifact is generated from the
public allowlist into `nightly-public/` (`summary.json`, `detailed-report.json`,
`index.html`); raw evaluation directories and raw logs are never uploaded.
