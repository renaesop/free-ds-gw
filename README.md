# Free DS Gateway

**English** · [简体中文](./README.zh-CN.md)

Access DeepSeek V4.1 Flash 1214 through a single OpenAI-compatible endpoint. The gateway routes requests based on the session, each provider’s availability window, and local quotas. The embedded [Bifrost Go SDK](https://github.com/maximhq/bifrost) v1.21.0 manages provider keys, connection pools, and both streaming and non-streaming requests. You don’t need to install Bifrost, Redis, or a separate database.

**By default, the gateway listens on localhost only and paid providers are disabled.** Use it for personal or internal development and evaluation. Any enabled provider may receive the full request, including message history, tool arguments, and images. Enable only providers you trust and are authorized to use. AMD and ModelScope are for development and evaluation only. Don’t share their keys, use them in production, or send them sensitive data.

## Deploy from GitHub Container Registry (GHCR)

[Build history](https://github.com/renaesop/free-ds-gw/actions/workflows/ghcr.yml) · [Container image](https://github.com/renaesop/free-ds-gw/pkgs/container/free-ds-gw) · [Compose file](https://github.com/renaesop/free-ds-gw/blob/main/compose.ghcr.yaml)

The image supports Linux on amd64 and arm64. Install Docker and Compose v2 on the server. With the built-in routing configuration, you only need `compose.yaml` and a local `.env` file. You can deploy without Go, a source checkout, or a local build.

### First installation

Run these commands in an empty directory on the server. They download the Compose file and an empty environment template, then generate a random gateway token locally. If you already have a `.env` file, the commands preserve its contents.

```bash
mkdir -p free-ds-gw && cd free-ds-gw
base=https://raw.githubusercontent.com/renaesop/free-ds-gw/main
curl -fsSL "$base/compose.ghcr.yaml" -o compose.yaml
curl -fsSL "$base/.env.example" -o .env.example
if [ ! -e .env ]; then
  (umask 077 && sed "s/^GATEWAY_API_KEY=$/GATEWAY_API_KEY=$(openssl rand -hex 32)/" .env.example > .env)
fi
chmod 600 .env
```

Open `.env` in a local editor and add at least one provider API key. You can also supply a prepared `.env` file. Keep `GATEWAY_API_KEY` private. Clients use it to authenticate with the gateway. Keep all keys out of Git, Compose files, container images, and Actions logs.

For a private GHCR package, run `docker login ghcr.io -u YOUR_GITHUB_USERNAME` with an account that can read the package. At the password prompt, enter a GitHub personal access token (classic) with the `read:packages` scope. Public packages allow anonymous pulls. The server only needs read access. GitHub manages repository and package visibility separately.

```bash
docker compose pull
docker compose up -d
docker compose ps
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8787/healthz
```

If you’ve already cloned the repository, run `docker compose -f compose.ghcr.yaml up -d --pull always` from its root. The repository’s `compose.yaml` is for source builds and locally loaded images.

### Updates and rollbacks

- To update, run `docker compose pull && docker compose up -d`. If only the keys have changed, run `docker compose up -d --force-recreate`.
- To select a published version, set `GATEWAY_TAG=sha-<full-40-character-commit-SHA>` or `GATEWAY_TAG=v1.2.3` in the server’s `.env`, then run the update command. The default tag is `latest`. To pin an immutable image, copy the digest reference `ghcr.io/renaesop/free-ds-gw@sha256:...` from the build summary into the Compose `image` field.
- The gateway listens on `127.0.0.1:8787` by default. Set `GATEWAY_PORT` in `.env` to change the host port. For access from another machine, use a restricted private network or a reverse proxy with TLS.
- The named volume `quota` stores usage counters and cooldowns. Keep the directory and Compose project names unchanged across updates. **Avoid `docker compose down -v`**, which deletes the volume. Recreating the container clears in-memory session bindings.

### Customize routing and availability

To override the built-in settings, download and edit `config.json` on the server. Reuse your existing file if you’ve already customized it.

```bash
test -e config.json || curl -fsSL https://raw.githubusercontent.com/renaesop/free-ds-gw/main/config.json -o config.json
chmod 644 config.json
```

Create `compose.override.yaml` alongside `compose.yaml` with the following contents.

```yaml
services:
  gateway:
    volumes:
      - ./config.json:/config.json:ro
```

Keep secrets out of `config.json` and make sure the container’s non-root user can read it. Run `docker compose up -d --force-recreate` to apply changes. This file continues to override the built-in configuration after upgrades.

### Image publishing

A push to `main` runs Go tests, static analysis, and Compose validation. If they pass, the workflow publishes `latest` and `sha-<full-commit-SHA>`. Pushing a `v*` tag publishes that tag and the commit tag while leaving `latest` unchanged. You can also run the workflow manually from Actions against `main` or a version tag.

The workflow uses the automatically issued `GITHUB_TOKEN`. Only the publishing job has `packages: write` permission. After publication, it checks the image manifest for both architectures and runs the image’s built-in `-check` on amd64. To update an existing server, run the update command above.

## ARTEX nightly evaluation

The nightly workflow builds ARTEX from upstream `main` and runs it in development mode with container sandboxing disabled. ARTEX uses this gateway as its OpenAI-compatible LLM provider. The evaluation environment includes isolated `eval_front` and `eval_back` networks, a reverse proxy for the system under test (SUT), OWASP Juice Shop, and an automated judge. See [nightly/README.md](nightly/README.md) for the architecture, metrics, and local setup.

The GitHub Actions workflow `.github/workflows/artex-nightly.yml` runs daily at 01:00 Beijing time (UTC+8) and also supports manual runs. Configure at least one of the following repository Actions secrets.

- For free or evaluation providers, set `AMD_API_KEY`, `VULTR_API_KEY`, `SANDBASE_API_KEY`, `ORCA_API_KEY`, or `OPENFERENCE_API_KEY`.
- For paid fallback, set `DEEPSEEK_API_KEY` or `OPENROUTER_API_KEY` and enable paid access. Select `allow_paid` for a manual run or set the repository variable `ARTEX_NIGHTLY_ALLOW_PAID=true` for scheduled runs.

Actions retains evaluation artifacts for 30 days, including JSON and Markdown reports, JSONL traces, and SUT logs.

### Evaluation results

[Live public report dashboard](https://renaesop.github.io/free-ds-gw/) · [Public-safe run history](https://github.com/renaesop/free-ds-gw/tree/reports) · [Report methodology](nightly/README.md)

The [Legacy historical results (not baseline)](https://renaesop.github.io/free-ds-gw/#legacy-results) section on both report pages shows these two full 19-challenge Juice Shop runs. They used different budgets and evaluator commits. Scores count newly solved challenges reported by `/api/Challenges`. Task goals and findings are recorded separately.

| Run | Trigger / budget | Solved | Pass rate | LLM turns | Input / output / cache tokens | Wall time | Outcome |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| [Actions #52445481894](https://github.com/renaesop/free-ds-gw/actions/runs/52445481894) | manual / 2h | 17 / 19 | 89.47% | 1,258 | 78,399,696 / 473,076 / 72,008,768 | 7,231.26 s | timeout (exit 4), scoring `final`, stop confirmed; unresolved `noSqlCommandChallenge`, `ssrfChallenge`; SUT 1,110 requests, 40.99% 4xx+5xx |
| [Actions #52424870507](https://github.com/renaesop/free-ds-gw/actions/runs/52424870507) | schedule / 1h | 11 / 19 | 57.89% | 456 | 25,957,844 / 181,326 / 23,774,400 | 3,327.87 s | done, scoring `final`, task goals 1/1; SUT 468 requests, 33.12% 4xx+5xx |

The [nightly dashboard](https://renaesop.github.io/free-ds-gw/) computes statistics from scheduled first attempts only. [All runs](https://renaesop.github.io/free-ds-gw/all-runs.html) also includes manual runs and retries. Manual validation may cover only part of the suite.

The two historical runs predate the current requirements for per-case evidence, immutable snapshots and sample IDs. Their original scores cannot be validated under that protocol. They provide context only and are excluded from baselines, trends, alert thresholds, comparisons and `history.json`.

**The single-task timeout and total budget default to 5 hours.** At 4.5 hours the evaluator snapshots truth before stopping an active task. A confirmed stop with a valid snapshot counts as `settled`, a successful completion like `done`. Later solves do not count. If either step fails, the task times out (exit 4). For a one-minute manual check, set both `task_timeout_sec` and `force_settle_sec` to `60`.

**Score and execution are independent.** A clean settlement normally exits 0 even with unsolved challenges. Enabling `fail_on_unsolved` makes a missed threshold exit 3. Healthy scheduled first attempts with complete metadata and final evidence can enter the baseline. The older archived smoke tests retain their `1/1` final scores and 60-second timeouts (exit 4). They remain outside the baseline.

This prototype covers only part of the regression system proposed in [ARTEX #1301](https://github.com/BaaRai/ARTEX/issues/1301). The issue should remain open.

## Build from source or load an offline image

Use Docker Compose v2 in the project directory. The following commands generate a local token from the template on first use and preserve any existing `.env` file.

```bash
if [ ! -e .env ]; then
  (umask 077 && sed "s/^GATEWAY_API_KEY=$/GATEWAY_API_KEY=$(openssl rand -hex 32)/" .env.example > .env)
fi
chmod 600 .env
chmod 644 config.json
```

Edit `.env` and add at least one provider key. Start with `VULTR_API_KEY`. Add `AMD_API_KEY` only for development and evaluation with sanitized data. You can leave the remaining provider keys blank.

If you copy `.env.example` manually, set `GATEWAY_API_KEY` to a separate, strong random token of at least 16 characters. Store keys only in environment variables or `.env`. The container reads the mounted `config.json` as a non-root user. Keep this file free of secrets.

**Build and start from source**

```bash
docker compose up -d --build
docker compose logs --tail=20 gateway
```

**Load a prebuilt image** if you have the Linux amd64 offline bundle containing `free-ds-gw.tar`. This skips compilation. Inference still requires internet access.

```bash
docker load -i free-ds-gw.tar
docker compose up -d --no-build
```

After changing keys or configuration, run `docker compose up -d --force-recreate`. To stop the gateway and keep the counters, run `docker compose down`. Deleting the `quota` volume erases local daily usage, rolling rate limits, and cooldown state.

### Send your first request

```bash
KEY=$(sed -n 's/^GATEWAY_API_KEY=//p' .env)
curl -sS -i http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' \
  -H 'X-Session-ID: evaluation-001' \
  -H 'X-Free-Only: true' \
  -d '{"model":"deepseek-v4.1-flash-1214","messages":[{"role":"user","content":"Reply with OK only."}],"max_tokens":128}'

curl -sS http://127.0.0.1:8787/v1/status -H "Authorization: Bearer $KEY"
```

In an OpenAI-compatible client, set the base URL to `http://127.0.0.1:8787/v1` and use your gateway token as the API key. Both `deepseek-v4.1-flash-1214` and `deepseek-flash` route to the same provider pool. The response preserves the model name returned by the provider.

Set `"stream":true` for server-sent events (SSE). Common Chat Completions fields such as function calls, structured output, and reasoning parameters depend on provider support. The gateway accepts only `n=1` and limits request bodies to 16 MiB. It does not expose arbitrary models, plugins, client-side routing overrides, or administrative endpoints.

## Reuse the prompt cache across turns

1. Give each task a unique `X-Session-ID`. Keep it stable across turns and include the conversation history. Without this header, the gateway uses `prompt_cache_key` or, if that’s missing, a hash of message roles and contents through the first user message. Set an explicit ID when different tasks share the same opening prompt.
2. Keep the system prompt, tool order, examples, and shared conversation history unchanged. Put new content at the end. The provider determines whether a request hits its cache. The gateway does not store or reuse model answers.
3. After a successful request, the gateway binds the session to the same provider and key in memory. Each success renews the binding for 180 minutes. The gateway keeps up to 10,000 bindings and clears them on restart. If the original free provider is busy, the gateway waits up to 1,500 ms before trying another provider. After a successful failover, subsequent requests use the new provider. When free providers become available again, they take priority over a previously used paid provider.

### Routing for new sessions

The gateway first checks availability windows, quotas, concurrency, request size, and streaming support. It then applies the preferences below. Existing sessions keep their binding when eligible, even if requests grow or switch to streaming. Hard limits always apply. Routing uses past measurements and current quotas. A single cache hit or miss does not trigger a switch.

| New session | Preferred provider | Reason |
| --- | --- | --- |
| Streaming | Openference | Warm requests with the same prefix had an 83.14% cache hit rate. Openference supports streaming only. Vultr is the next choice for large streaming requests. |
| Non-streaming with a JSON body of at least 48,000 bytes | Vultr | Four concurrent slots let Vultr handle large inputs and conserve AMD’s daily allowance. The gateway reconsiders this preference only for new sessions or on failover. |
| Non-streaming with a fixed prefix of at least 4,096 bytes and a total request size of at most 12,000 bytes | OrcaRouter | Two warm samples had a combined 98.84% hit rate. OrcaRouter gets priority only when more than 20 requests remain for the day. |
| Other non-streaming requests | AMD | Supports repeated cache reuse. In a five-turn test, turns three through five each had an 85.52% hit rate. |

- **Request size.** Routing uses bytes as a rough proxy for token count. `prefer_long` applies at or above `long_request_bytes`. For `prefer_prefix_bytes`, the gateway counts the JSON bytes of the tool definitions and the content of consecutive leading `system` and `developer` messages. It excludes user input and later turns.
- **Ties and reserves.** Configuration order breaks ties. If the preferred provider is unavailable, the gateway tries other eligible free providers first. OrcaRouter’s `daily_reserve` is a soft reserve. With 20 requests left, it loses priority for new sessions but can still serve bound sessions and failover traffic. The hard limit of 50 attempts includes failures.
- **AMD daily usage.** The gateway reads usage from AMD response headers. At 10% remaining or less, AMD gets lower priority for new requests. At zero, the gateway skips it until the quota resets. The latest snapshot may lag behind the last request. Until valid headers arrive, the gateway relies on local rate limits, HTTP 429 responses, and `Retry-After`.
- **SandBase fallback.** SandBase has `fallback_only` enabled. If all regular providers are temporarily busy, the gateway waits up to 5 seconds for a slot before trying a fallback. If all are in cooldown or out of daily quota, it looks for a fallback immediately. On 5xx errors, SandBase’s cooldown starts at 30 seconds (`backoff_seconds`) and doubles on consecutive failures up to 300 seconds. A longer provider-specified delay takes precedence. After cooldown, the gateway allows one trial request and restores normal concurrency on success.

## Providers and limits

These defaults are a starting point. Promotions, models, and account eligibility can change. The gateway counts **each upstream attempt** against the quota before sending it, including failures and failovers. It cannot see usage from other applications in the same organization.

| Provider | Default limits | What to check before use |
| --- | --- | --- |
| [AMD Token Factory](https://amd-aim.github.io/radeon-cloud-docs/zh-cn/api/usage/) | 48 requests per minute (RPM) locally, 2 concurrent | The tested account allows 60 RPM and 5 points per day. The local limit leaves 20% of the per-minute capacity in reserve. Check the official usage API and adjust the limits when switching accounts. Points reset at midnight Beijing time. Follow the [development and evaluation terms](https://amd-aim.github.io/radeon-cloud-docs/zh-cn/api/terms/). |
| [SandBase](https://www.sandbase.ai/models/deepseek/deepseek-v4.1-flash-1214-free) | 20 RPM, 1 concurrent, 200 per day | Last-resort fallback. The organization shares the quota, which resets at 08:00 Beijing time. Set `daily_requests` to 192 to leave 8 requests in reserve. |
| [Vultr](https://api.vultrinference.com/docs/models/deepseek-v4.1-flash-1214%3Afree) | 30 RPM, 4 concurrent | Uses the MXFP4 version. Confirm that your account has access and report evaluation results separately by provider. |
| [OrcaRouter](https://api.orcarouter.ai/api/free-package/public) | 10 RPM, 1 concurrent, 50 per day | Limits come from the public API for accounts with no deposits. The quota resets at 08:00 Beijing time. The provider does not publish a per-request input limit, so the gateway currently caps requests at 12,000 bytes. Check account eligibility. |
| [Openference](https://openference.com/free-ai-api) | 30 RPM, 1 concurrent | Streaming only. Accounts without a subscription need a balance of at least USD 1. The gateway automatically skips this provider starting at 00:00 UTC on 2027-02-01. |
| [ModelScope](https://www.modelscope.cn/docs/model-service/API-Inference/limits) | 3 RPM locally, 1 concurrent | Disabled by default. For free development trials only. Consumes ModelScope credits and requires a linked, identity-verified Alibaba Cloud account. Pin version 1214 and disable `:auto`. |
| [DeepSeek (official)](https://api-docs.deepseek.com/zh-cn/quick_start/pricing/) | Paid, 20 per day | Available only during the configured off-peak hours. The required `deepseek-flash` alias tracks a rolling version that may change. |
| [OpenRouter / ModelRun](https://openrouter.ai/api/v1/models/deepseek/deepseek-v4.1-flash-1214/endpoints) | Paid, 10 per day | Pins `modelrun/fp4` and disables automatic failover inside OpenRouter. |

AI BBS is absent from the defaults because free access to version 1214 is unverified. Model names in the free tier must end in `:free` or `-free`. Always check the provider’s actual prices and configure account spending limits.

New providers must support OpenAI Chat Completions and Bearer authentication. The gateway appends `/chat/completions` to `base_url`. Each provider name has its own counters. Avoid configuring the same shared account quota under multiple names.

## Availability windows and paid fallback

Edit the top-level `timezone` and `windows` fields in `config.json`. To accept new requests only from 23:00 to 02:00 the next day in Beijing, replace those two fields as shown below and keep the rest of the configuration.

```json
{
  "timezone": "Asia/Shanghai",
  "windows": ["23:00-02:00"]
}
```

- The top-level window controls all inference requests. Each provider can also set `windows`. Both windows must be open. Windows repeat daily, include the start minute, and exclude the end minute. You can specify multiple intervals and cross midnight. Omit `windows` for all-day access or set it to `[]` to disable access. Daily quotas reset at midnight in `reset_timezone`, which defaults to the top-level time zone.
- Once a window closes, the gateway rejects new requests and new failover attempts. Generations already in progress can finish. The official paid DeepSeek provider defaults to 18:00–09:00 the next day and 12:00–14:00 Beijing time every day, including weekends and holidays.
- To enable paid fallback, set `"allow_paid": true` and supply the corresponding provider keys. The gateway supports up to two paid providers. Supply just one key to enable only that provider. The default output limit is 4,096 tokens per request. The gateway skips a provider if the request explicitly asks for more than its limit. Providers may charge for timed-out attempts even after failover. Request and output limits cannot guarantee a spending cap, so set a budget on each paid platform.
- Send `X-Free-Only: true` to exclude paid providers for a single request. AMD and ModelScope remain eligible and may consume daily evaluation points or credits. If you require strictly free models, leave both keys blank and check the other providers’ pricing policies.

## Monitoring and troubleshooting

| Endpoint or field | What it tells you |
| --- | --- |
| `GET /healthz` | Checks that the process is running. This is the only endpoint that does not require a Bearer token. |
| `GET /v1/models` | Lists the two supported model aliases. |
| `GET /v1/status` | Shows whether each provider’s window is open, along with its rolling one-minute usage, daily usage, concurrency, cooldown in seconds, and statistics since startup. A daily limit of 0 means there is no local daily cap. |
| `X-Gateway-Provider` / `X-Gateway-Tier` | The selected provider and its tier. |
| `X-Gateway-Attempts` / `X-Request-ID` | The number of upstream attempts and the ID you can use to find the request in gateway logs. |
| `X-Gateway-Sticky` / `X-Gateway-Switched` | Whether the request reused a binding or switched away from one. Both are `false` for new sessions. |
| `cache_hit_ratio` | Total cached tokens divided by total input tokens for requests with cache data. Returns `null` when unavailable. Supports both `prompt_cache_hit_tokens` and `prompt_tokens_details.cached_tokens`. |
| `sticky_cache_hit_ratio` | Input-token-weighted hit rate for requests that reused a session binding and reported cache data. The gateway tracks session stickiness separately. |
| `daily_remaining` / `daily_reserve` | Remaining local daily requests and the soft reserve. The remaining count is `null` when there is no daily request limit. |
| `daily_points` | AMD’s reported daily limit, remaining points, and reset time. Returns `null` until data is available. |
| `consecutive_failures` / `fallback_only` | The number of consecutive failures that triggered cooldown and whether the provider serves only as a last resort. |

- **Rate limits and storage.** The gateway checks a rolling 60-second window, concurrency, and daily quotas. It writes counters to bbolt before forwarding requests and stops forwarding if a write fails. Only one instance can use a given state file. Quotas and cooldowns survive restarts. The `since_start` counters reset.
- **Retries and failover.** HTTP 429 triggers a cooldown. The gateway honors `Retry-After` and backs off exponentially on consecutive failures. Timeouts, 5xx responses, invalid keys, insufficient balances, provider input limits, and invalid responses can trigger failover. Each request tries a given provider at most once. Ordinary parameter errors return immediately. The gateway keeps raw provider errors out of client responses.
- **Streaming.** The gateway can switch providers until it sends the first valid chunk. If the stream breaks after that, the gateway sends an SSE error and closes the stream to avoid duplicate generation or mixing two providers’ answers. The default timeout is 180 seconds per attempt, with a 60-second stream idle timeout. Increase these values for longer reasoning tasks.
- **HTTP errors.** For 401, check the gateway token. For 403, check the top-level availability window. A 503 can indicate that no provider is eligible, quotas are exhausted, or state storage has failed. Check the error code, `Retry-After`, and `/v1/status`. Avoid stacking automatic retries across client layers to reduce the risk of duplicate charges.
- **Logs and verification.** The gateway logs the provider, status, duration, and any switch for each attempt. It omits prompts and keys. When connecting a provider for the first time, use sanitized examples to verify the actual model, tool calls, cache fields, and billing. Keep this personal gateway off the public internet in production environments.

## Local development and testing

Use Go 1.27.4 or later. When running the binary directly, supply keys through the process environment. The gateway does not load `.env` itself. Docker Compose injects the variables automatically.

```bash
go run . -check
go test -race -cover ./...
go vet ./...
go run . -listen 127.0.0.1:8787 -config config.json -state data/quota.db
```

The `-check` flag validates the configuration and lists loaded providers without testing their keys. The default tests use the real Bifrost SDK with local mock services and consume no inference quota.

`TestNightlyAdmission` spreads 600 independent requests evenly over three simulated hours. The mix is 60% short, 30% medium, and 10% long. For non-streaming requests with the default configuration, AMD receives 360 short requests and Vultr receives 240 medium and long requests. The test covers local admission decisions only. It does not simulate real latency, points, caching, provider rejections, or usage by other tasks.

### Run live tests against free providers

**These optional integration tests consume real free-tier quota or AMD daily evaluation points.** The default test run skips them. Run them with Go from the gateway directory after setting provider keys in the process environment. Stop any process using the same `data/quota.db` first so the tests can reuse that quota file. Docker’s named volume is separate from the host’s `data` directory. The tests refuse to run when `allow_paid` is enabled.

```bash
FREE_DS_LIVE=1 go test -v -count=1 -run '^TestLiveFree$' .
FREE_DS_ONLY=sandbase FREE_DS_LIVE_429=1 go test -v -count=1 -run '^TestLive429$' .
```

- The first command tests each free or evaluation provider in isolation if it has a key and its availability window is open. It makes up to three requests per provider, five seconds apart, with a fixed synthetic prefix and a different final question. The last request uses streaming. Streaming-only providers stream every request. Set `FREE_DS_STREAM=1` to force streaming throughout or `FREE_DS_ONLY=amd` to test just AMD. Each response is limited to 96 tokens.
- Check `input`, `hit`, and `sticky` for each request. To calculate the warm-cache hit rate, divide the total cached tokens from requests two and three by their total input tokens. Exclude requests without cache data from both totals. Three requests can verify behavior but cannot predict long-term performance.
- If at least two providers succeed, the test temporarily lowers the first provider’s local RPM limit and tries a streaming request in the same session through another live provider. The configuration file stays unchanged.
- The second command simulates a preferred provider that returns HTTP 429 with `Retry-After`, then sends one real streaming request to the selected free provider. Only the local mock uses placeholder credentials. Normal limits and quotas apply to the live provider. You can verify failover without exhausting its quota.

### Runtime configuration

This version ships with identical `config.json` and `config.live.json` files. Both disable paid providers and ModelScope, omit 77AI, and contain no keys. The source-build Compose file reads `config.json` by default. If you customized `config.live.json` separately, set `GATEWAY_CONFIG=config.live.json` in `.env` and run `docker compose up -d --force-recreate`. When starting the binary directly, select a file with `-config`.

OrcaRouter’s free tier passed non-streaming, streaming, and rate-limit failover tests. If you receive `429 err_free_access_denied`, sign in as the owner of the workspace that created the key. Open **Settings → Account → Linked accounts** and check whether the linked GitHub account meets the [free-tier eligibility requirements](https://docs.orcarouter.ai/zh/routing/free-models). Waiting for the rate limit to reset won’t resolve an eligibility issue. The gateway sends requests to OrcaRouter only if they are 12,000 bytes or smaller. Each prompt must also meet the provider’s limits.
