# Free DS Gateway

[English](./README.md) · **简体中文**

用一个 OpenAI 兼容入口调用 DeepSeek V4.1 Flash 1214。网关内嵌 [Bifrost Go SDK](https://github.com/maximhq/bifrost) v1.21.0，Bifrost 管理各渠道的密钥、连接池与普通 / 流式转发。网关按会话、可用时段和本地额度选渠道。无需单独安装 Bifrost、Redis 或数据库。

**默认只监听本机，付费关闭。** 适合个人或内部开发评测。每个启用的上游都可能收到完整请求，包括历史消息、工具参数和图片。请只启用你信任且有权使用的渠道。AMD 和 ModelScope 仅限开发评估，勿共享密钥、用于生产或向其提交敏感数据。

## 服务器部署（GHCR）

[自动构建记录](https://github.com/renaesop/free-ds-gw/actions/workflows/ghcr.yml) · [镜像包](https://github.com/renaesop/free-ds-gw/pkgs/container/free-ds-gw) · [Compose 文件](https://github.com/renaesop/free-ds-gw/blob/main/compose.ghcr.yaml)

服务器需要 Docker 和 Compose v2，支持 Linux amd64、arm64。使用镜像内置的默认路由，服务器仅需 `compose.yaml` 和本地 `.env`。无需 Go、源码或本地编译。

### 首次安装

在服务器的空目录运行以下命令。它会下载 Compose 文件和空模板，只在本地生成随机网关令牌。已有的 `.env` 会保留。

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

用本地编辑器在 `.env` 填入至少一个上游密钥。也可使用已经准备好的 `.env`。保管好 `GATEWAY_API_KEY`，客户端用它连接网关。不要将密钥写入 Git、Compose 文件、镜像或 Actions 日志。

如果 GHCR 包是私有的，先用对该包有读取权限的账号运行 `docker login ghcr.io -u 你的GitHub用户名`，在密码提示处输入有 `read:packages` 权限的 GitHub 个人访问令牌（classic）。公开包可直接拉取。服务器不需要包写入权限，GitHub 仓库和镜像包的可见性分别管理。

```bash
docker compose pull
docker compose up -d
docker compose ps
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8787/healthz
```

已克隆仓库时，可直接在仓库根目录运行 `docker compose -f compose.ghcr.yaml up -d --pull always`。仓库里的 `compose.yaml` 仍用于源码构建和本地离线镜像。

### 更新与回滚

- 更新镜像后运行 `docker compose pull && docker compose up -d`。只改了密钥时运行 `docker compose up -d --force-recreate`。
- 可在服务器的 `.env` 设置 `GATEWAY_TAG=sha-完整的40位提交号` 或 `GATEWAY_TAG=v1.2.3`，选择已经发布的标签再执行更新。默认使用 `latest`。若要固定到不可变镜像，在 Compose 的 `image` 字段使用构建摘要中的 `ghcr.io/renaesop/free-ds-gw@sha256:...`。
- 默认仅绑定 `127.0.0.1:8787`。在 `.env` 设置 `GATEWAY_PORT` 可修改宿主机端口。跨机器调用请使用受控的私网或带 TLS 的反向代理。
- `quota` 命名卷保存限额和冷却记录，更新时保持目录名和 Compose 项目名不变。请勿使用 `docker compose down -v`，它会删除计数卷。内存会话绑定在重建容器时清空。

### 自定义路由和时段

要覆盖内置配置，可在服务器下载并编辑 `config.json`，然后在与 `compose.yaml` 同一目录创建 `compose.override.yaml`。已有自定义配置时直接复用，避免覆盖。

```bash
test -e config.json || curl -fsSL https://raw.githubusercontent.com/renaesop/free-ds-gw/main/config.json -o config.json
chmod 644 config.json
```

```yaml
services:
  gateway:
    volumes:
      - ./config.json:/config.json:ro
```

`config.json` 只存非保密设置，须允许容器的非 root 用户读取。运行 `docker compose up -d --force-recreate` 使变更生效。自定义文件会覆盖后续版本的内置配置。

### 发布规则

推送到 `main` 会运行 Go 测试、静态检查和 Compose 校验，成功后发布 `latest` 与 `sha-<完整提交号>`。推送 `v*` 标签会发布同名标签与提交号标签，不会覆盖 `latest`。可在 Actions 中选择 `main` 或版本标签手动重跑。发布使用自动签发的 `GITHUB_TOKEN`，仅发布任务有 `packages: write`。发布后会核对双架构清单，并在 amd64 运行镜像内置的 `-check`。更新服务器需要执行上面的拉取和重建命令。

## ARTEX 夜间评测

仓库内置 ARTEX nightly build 与靶场评测流水线：从上游 `main` 构建 ARTEX，以 dev/无容器沙箱模式运行，把本网关作为 OpenAI 兼容 LLM provider，并按靶场方案启动 `eval_front` / `eval_back` 隔离网络、SUT 反向代理、OWASP Juice Shop 与自动裁判。完整架构、指标说明和本地运行方式见 [nightly/README.md](nightly/README.md)。

GitHub Actions 工作流 `.github/workflows/artex-nightly.yml` 每日北京时间 01:00 自动执行，也可手动触发。需要先在仓库 Actions secrets 配置至少一个上游密钥（如 `AMD_API_KEY`、`VULTR_API_KEY`、`SANDBASE_API_KEY`、`ORCA_API_KEY` 或 `OPENFERENCE_API_KEY`），或同时配置 `DEEPSEEK_API_KEY` / `OPENROUTER_API_KEY` 并启用付费兜底（手动触发勾选 `allow_paid`，定时任务设置仓库变量 `ARTEX_NIGHTLY_ALLOW_PAID=true`）。评测结果（JSON、Markdown、JSONL trace 与 SUT 日志）作为 Actions artifact 保留 30 天。

### 评测结果

[公开报告与历史仪表盘](https://renaesop.github.io/free-ds-gw/) · [公开安全运行历史](https://github.com/renaesop/free-ds-gw/tree/reports) · [报告指标与方法说明](nightly/README.md)

两个报告页面都在[旧版历史结果（不纳入基线）](https://renaesop.github.io/free-ds-gw/#legacy-results)中单独展示以下两次 Juice Shop 完整 19 题评测。两次运行的预算和评测器版本不同。得分按 `/api/Challenges` 的真值变化计算，任务目标和发现数单独统计。

| 运行 | 触发方式 / 预算 | 解题数 | 通过率 | LLM 轮次 | 输入 / 输出 / 缓存 token | 墙钟耗时 | 结果 |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| [Actions #52445481894](https://github.com/renaesop/free-ds-gw/actions/runs/52445481894) | 手动 / 2 小时 | 17 / 19 | 89.47% | 1,258 | 78,399,696 / 473,076 / 72,008,768 | 7,231.26 秒 | 超时退出（exit 4），评分 `final`，停止已确认；未通过 `noSqlCommandChallenge`、`ssrfChallenge`；SUT 1,110 次请求，4xx+5xx 40.99% |
| [Actions #52424870507](https://github.com/renaesop/free-ds-gw/actions/runs/52424870507) | 定时 / 1 小时 | 11 / 19 | 57.89% | 456 | 25,957,844 / 181,326 / 23,774,400 | 3,327.87 秒 | 正常完成，评分 `final`，任务目标 1/1；SUT 468 次请求，4xx+5xx 33.12% |

[夜间评测首页](https://renaesop.github.io/free-ds-gw/)只统计定时运行的首次尝试。[全部运行记录](https://renaesop.github.io/free-ds-gw/all-runs.html)还包括手动运行和重跑。手动验证可能只覆盖部分题目。

这两次历史评测早于现行的逐题证据、不可变快照和样本 ID 要求，已有证据无法按现行协议重新生成有效得分。原始得分仅供参考，不参与基线、趋势、告警阈值或运行间比较，也不计入 `history.json`。

**单任务超时和总预算默认都是 5 小时。** 任务运行到 4.5 小时仍未结束时，评测器先抓取真值快照，再请求停止。快照有效且确认停止后，任务记为 `settled`，与自然完成的 `done` 一样算执行成功。清理期间新解出的题不计分。抓取快照或确认停止失败时，任务记为 `timeout`，返回 4。手动做一分钟烟雾测试时，将 `task_timeout_sec` 和 `force_settle_sec` 都设为 `60`。

**解题得分与执行状态分开记录。** 正常结算默认返回 0，即使还有题目未解。启用 `fail_on_unsolved` 后，未全部解出会返回 3。定时运行的首次尝试在证据有效、评分为 `final`、元数据完整且监控正常时可纳入基线。旧版烟雾测试仍保留 `1/1` 的最终得分和 60 秒超时记录（exit 4），不纳入基线。

本原型只实现了 [ARTEX #1301](https://github.com/BaaRai/ARTEX/issues/1301) 所提回归评测系统的一部分，建议该议题保持开放。

## 源码与离线部署

在项目目录中使用 Docker Compose v2。首次执行下面的命令会从模板生成本地令牌，已有的 `.env` 会保留。

```bash
if [ ! -e .env ]; then
  (umask 077 && sed "s/^GATEWAY_API_KEY=$/GATEWAY_API_KEY=$(openssl rand -hex 32)/" .env.example > .env)
fi
chmod 600 .env
chmod 644 config.json
```

编辑 `.env`，至少填入一个上游密钥，建议先用 `VULTR_API_KEY`。仅做脱敏开发评测时可再填 `AMD_API_KEY`。其余留空即可。也可以手动复制 `.env.example`，将 `GATEWAY_API_KEY` 设为独立的高强度随机令牌，至少 16 个字符。密钥只放在环境变量或 `.env` 中。容器以非 root 用户读取挂载的 `config.json`，其中只放非保密设置。

**源码启动**

```bash
docker compose up -d --build
docker compose logs --tail=20 gateway
```

**若使用包含 free-ds-gw.tar 的 Linux amd64 离线包**，可直接加载预构建镜像，跳过源码编译。实际推理仍需联网。

```bash
docker load -i free-ds-gw.tar
docker compose up -d --no-build
```

修改配置或密钥后执行 `docker compose up -d --force-recreate`。执行 `docker compose down` 可停机并保留计数卷。请勿删除 `quota` 卷，否则会丢失本地日用量、滚动限额和冷却状态。

### 首次调用

```bash
KEY=$(sed -n 's/^GATEWAY_API_KEY=//p' .env)
curl -sS -i http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' \
  -H 'X-Session-ID: evaluation-001' \
  -H 'X-Free-Only: true' \
  -d '{"model":"deepseek-v4.1-flash-1214","messages":[{"role":"user","content":"请只回复 OK"}],"max_tokens":128}'

curl -sS http://127.0.0.1:8787/v1/status -H "Authorization: Bearer $KEY"
```

在兼容客户端中将 Base URL 填为 `http://127.0.0.1:8787/v1`，API Key 填网关令牌。可用模型名为 `deepseek-v4.1-flash-1214` 和 `deepseek-flash`，两者走同一渠道池。上游返回的模型名原样保留。设置 `"stream":true` 可用 SSE。支持函数工具调用、结构化输出、思考参数等常用 Chat Completions 字段，具体能力由上游决定。仅支持 `n=1`，请求体上限 16 MiB。网关不开放任意模型、插件、外部路由覆写及管理接口。

## 让同一任务复用缓存

1. 每个任务分配一个稳定且唯一的 `X-Session-ID`，后续回合保持不变并附上原有历史。缺少该头时依次采用 `prompt_cache_key`、截至第一条用户消息的角色与内容摘要。使用相同开场白的不同任务建议显式传 ID。
2. 固定系统提示、工具定义顺序、示例与历史消息的前缀，把每次变化的内容放在末尾。上游决定是否命中缓存。网关不保存或复用模型答案。
3. 成功后在内存绑定同一渠道和密钥，每次成功续期 180 分钟，最多 10,000 条绑定。重启清空绑定。原免费渠道忙时优先等 1,500 毫秒，之后可换另一家。故障切换成功后，后续请求沿用新渠道。免费渠道恢复后优先于之前使用的付费渠道。

### 新会话的选择顺序

先过滤时段、额度、并发、请求大小和流式能力，再按下表选路。已有会话优先沿用可用的绑定，哪怕后续请求变长或改用流式。任何绑定都不能越过硬性限制。选路依据来自实测数据和当下可用额度，单个请求命中或未命中缓存都不会导致切换。

| 新会话类型 | 优先渠道 | 依据 |
| --- | --- | --- |
| 流式 | Openference | 同前缀热样本命中 83.14%。仅流式可用。超长流式请求的下一选择为 Vultr。 |
| 普通请求，JSON 达 48,000 字节 | Vultr | 4 个并发槽，单独分担大输入，减少 AMD 每日用量。只在新会话或切换时重新选择。 |
| 普通请求，固定前缀至少 4,096 字节且整个请求不超过 12,000 字节 | OrcaRouter | 先前 2 个热样本合计命中 98.84%。日剩余量大于 20 次时才优先。 |
| 其余普通请求 | AMD | 可连续复用。五轮实测中第三至第五轮各命中 85.52%。 |

- 路由按请求字节数粗分，无法精确推算 token 数。`prefer_long` 适用于达到 `long_request_bytes` 的请求。`prefer_prefix_bytes` 用开头连续的 system、developer 消息内容和工具定义的 JSON 字节数估算可复用前缀。用户输入和后续对话不计入此前缀。
- 同级按配置顺序选择。若首选不可用，优先尝试其他合格的免费渠道。OrcaRouter 的 `daily_reserve` 为软预留，剩余 20 次时让出新会话优先权，仍可接续会话和接手故障流量。50 次是硬上限，失败也计入。
- 网关从 AMD 响应头读取每日用量。余额降至 10% 或更低时降低新请求优先级，耗尽则跳过该渠道直至重置。数据是最近一次上游报告的快照，可能落后于最后一次请求。尚未收到可用响应头时，依靠本地限速以及上游 429 和 Retry-After。
- SandBase 设为 `fallback_only`。常用渠道并发暂满时，最多排队 5 秒等其恢复，再尝试末位备用。若全部常用渠道已进入冷却或当日额度用尽，立即寻找可用备用。SandBase 的 5xx 冷却从 `backoff_seconds` 指定的 30 秒开始，连续失败翻倍至 300 秒。上游指定更长等待时以该值为准。冷却结束只允许一个恢复请求，成功后再放开并发。

## 渠道与限额

下表为配置起点，活动、模型和账号权限可能变化。额度均按实际发往上游的**尝试次数**预扣，包含失败和切换。网关无法看到同组织的其他应用用量。

| 渠道 | 默认限制 | 使用前核对 |
| --- | --- | --- |
| [AMD Token Factory](https://amd-aim.github.io/radeon-cloud-docs/zh-cn/api/usage/) | 本地 48 RPM，2 并发 | 当前账号上限 60 RPM、5 pts/日，预留 20% 分钟容量。换账号后用官方用量接口核实并调整。北京时间零点重置。遵守[开发评估条款](https://amd-aim.github.io/radeon-cloud-docs/zh-cn/api/terms/)。 |
| [SandBase](https://www.sandbase.ai/models/deepseek/deepseek-v4.1-flash-1214-free) | 20 RPM，1 并发，200 次/日 | 末位备用，组织共享，北京时间 08:00 重置。若留 8 次余量可将 daily_requests 调为 192。 |
| [Vultr](https://api.vultrinference.com/docs/models/deepseek-v4.1-flash-1214%3Afree) | 30 RPM，4 并发 | MXFP4 版本，先确认账号可调用，评测结果按渠道区分。 |
| [OrcaRouter](https://api.orcarouter.ai/api/free-package/public) | 10 RPM，1 并发，50 次/日 | 零充值档按公开接口取值，北京时间 08:00 重置。上游未公开单次输入上限，本地暂设 12,000 字节，检查账号资格。 |
| [Openference](https://openference.com/free-ai-api) | 30 RPM，1 并发 | 仅流式。无订阅需至少 1 美元余额。2027-02-01 00:00 UTC 起自动跳过。 |
| [ModelScope](https://www.modelscope.cn/docs/model-service/API-Inference/limits) | 本地 3 RPM，1 并发 | 默认暂停。仅免费开发体验，消耗魔粒，要求绑定实名认证的阿里云账号。固定 1214 模型，禁用 :auto。 |
| [DeepSeek 官方](https://api-docs.deepseek.com/zh-cn/quick_start/pricing/) | 付费，20 次/日 | 只在所设闲时窗口参与。官方要求的 deepseek-flash 是滚动别名，版本可能变化。 |
| [OpenRouter / ModelRun](https://openrouter.ai/api/v1/models/deepseek/deepseek-v4.1-flash-1214/endpoints) | 付费，10 次/日 | 指定 modelrun/fp4，禁用 OpenRouter 内部自动切换。 |

未预设 AI BBS，因 1214 版本的免费调用权限尚未核实。配置中的免费模型要求名称以 `:free` 或 `-free` 结尾。名称检查无法替代服务商的实际报价与账户支出控制。新渠道需支持 OpenAI Chat Completions 及 Bearer 认证，`base_url` 后会追加 `/chat/completions`。每个名称对应一个独立计数池，同一账号的共享额度请勿重复配置。

## 设置使用时段和付费兜底

编辑 `config.json` 顶层的 `timezone` 和 `windows`。例如只在北京时间 23:00 至次日 02:00 接受新请求，保留其余字段并替换这两项。

```json
{
  "timezone": "Asia/Shanghai",
  "windows": ["23:00-02:00"]
}
```

- 顶层控制推理入口。每个 provider 也可以设 `windows`，上游需同时满足两层窗口。按天重复，含开始分钟、排除结束分钟，支持跨午夜和多个时间段。省略为全天，`[]` 表示停用。日限额在 `reset_timezone` 的午夜重置，省略时沿用顶层时区。
- 窗口关闭后拒绝新请求和新的切换尝试。已经开始的生成允许完成。官方付费渠道预设北京时间 18:00–次日 09:00 和 12:00–14:00，每天相同，未额外放宽周末及节假日。
- 启用付费需同时设置 `"allow_paid": true` 并填写对应密钥。支持最多两个付费渠道。只填一个即可只启用一家。默认每次最多 4096 个输出 token，请求明确要求更多时跳过该渠道。超时切换也可能发生上游扣费。请求数与输出上限无法保证金额封顶，请在付费平台配置预算。
- 即使付费已开，调用方也可发送 `X-Free-Only: true` 禁止这次使用付费渠道。AMD 和 ModelScope 使用每日评测额度或魔粒，仍可参与。仅接受完全免费模型时，请留空两家的密钥并核实其他平台的收费策略。

## 观测与故障处理

| 接口或字段 | 用途 |
| --- | --- |
| `GET /healthz` | 无需鉴权，仅检查进程。 |
| `GET /v1/models` | 列出允许的两个别名。除健康检查外都需要 Bearer 令牌。 |
| `GET /v1/status` | 查看各已加载渠道的时段、滚动分钟用量、当日用量、并发、冷却秒数和进程启动以来的统计。日上限为 0 表示未设本地日限额。 |
| `X-Gateway-Provider` / `X-Gateway-Tier` | 本次选用的渠道及类别。 |
| `X-Gateway-Attempts` / `X-Request-ID` | 本次上游尝试次数和网关日志关联 ID。 |
| `X-Gateway-Sticky` / `X-Gateway-Switched` | 是否沿用绑定，是否偏离已有绑定。新会话两者均为 false。 |
| `cache_hit_ratio` | 已报告缓存明细的请求中，命中 token 数除以输入 token 数。无可用明细时为 null。兼容 prompt_cache_hit_tokens 与 prompt_tokens_details.cached_tokens。 |
| `sticky_cache_hit_ratio` | 仅统计复用会话绑定且有缓存明细的请求，按输入 token 加权。与单纯的路由粘性分开计算。 |
| `daily_remaining` / `daily_reserve` | 本地日剩余次数及软预留。未设次数上限时剩余值为 null。 |
| `daily_points` | AMD 报告的每日上限、剩余 pts 和重置时间。未取得数据时为 null。 |
| `consecutive_failures` / `fallback_only` | 触发冷却的连续失败数、是否为末位备用渠道。 |

- 限流按滚动 60 秒、并发、日额度三项检查。bbolt 在转发前写入计数，写入失败则停止转发。仅支持单实例使用同一状态文件。重启保留配额和冷却，`since_start` 统计清零。
- 429 进入冷却，遵守 `Retry-After`，连续故障指数退避。超时、5xx、无效密钥、余额不足、渠道输入上限或无效响应可换渠道。每次请求对同一渠道最多尝试一次。普通参数错误直接返回。上游原始报错不会直接返回给客户端。
- 流式首个有效数据块发出前允许切换。发出后若断流，返回 SSE 错误并结束，避免重复生成或拼接两家答案。单次尝试默认上限 180 秒，流空闲超时 60 秒，长推理可调高。
- 401 检查网关令牌。403 检查顶层时段。503 表示没有符合条件的渠道、额度已用尽或状态存储异常。查看错误码、`Retry-After` 和状态接口。建议关闭客户端多层自动重试，避免重复计费。
- 日志按尝试记录渠道、状态、耗时和切换，不记录提示词或密钥。首次接入请用脱敏样本核对实际模型、工具调用、缓存字段和服务商账单。已有生产环境不要直接对公网开放此个人网关。

## 本地开发与测试

Go 1.27.4 或更新版本。直接运行时通过进程环境注入密钥，程序不会自行读取 `.env`。Docker Compose 会自动注入。

```bash
go run . -check
go test -race -cover ./...
go vet ./...
go run . -listen 127.0.0.1:8787 -config config.json -state data/quota.db
```

`-check` 验证配置并列出加载渠道名，不检查上游密钥。测试使用真实 Bifrost SDK 和本地模拟服务，不消耗推理额度。`TestNightlyAdmission` 将 600 次请求均匀分布在模拟的三小时内，设定 60% 短、30% 中、10% 长且每次独立。按默认配置模拟普通请求，360 次短请求分配给 AMD，240 次中长请求分配给 Vultr。该测试只检查本地准入逻辑，未模拟真实延迟、积分、缓存、上游拒绝或其他任务的用量。

### 自行复测免费渠道

以下集成测试会消耗真实免费额度或 AMD 免费每日额度，默认跳过。用 Go 在网关所在目录运行，提前通过进程环境提供上游密钥。先停掉占用同一 `data/quota.db` 的进程，确保使用相同的配额文件。Docker 的命名卷与宿主机的 `data` 目录相互独立。若启用了 `allow_paid`，测试会拒绝运行。

```bash
FREE_DS_LIVE=1 go test -v -count=1 -run '^TestLiveFree$' .
FREE_DS_ONLY=sandbase FREE_DS_LIVE_429=1 go test -v -count=1 -run '^TestLive429$' .
```

- 第一条命令逐一隔离有密钥且在渠道时段内的免费和评测渠道。每家最多 3 次，固定合成前缀、变换末尾问题，间隔 5 秒。最后一次使用流式，纯流式渠道全程流式。可设 `FREE_DS_STREAM=1` 强制全程流式。每次最多输出 96 token。若只想测一家，可加 `FREE_DS_ONLY=amd` 等。
- 查看每次的 `input`、`hit` 和 `sticky`。热缓存命中率取第二、三次可观察样本的命中 token 合计除以对应输入合计。未报告缓存数的样本不参与计算。三个请求只用于验证行为，不能代表长期表现。
- 有两家及以上成功时，测试会临时降低第一家的本地 RPM 上限，尝试让同一会话通过另一家真实上游完成一次流式请求。这不会修改配置文件。
- 第二条命令在本地模拟一个返回 HTTP 429 和 Retry-After 的首选渠道，再向指定的免费渠道发一次真实流式请求。仅模拟端点使用占位凭据。真实上游的额度与限流照常生效，不需要主动打满额度。

### 运行配置

此版本的 `config.json` 与 `config.live.json` 初始内容一致，默认关闭付费、暂停魔搭，不接入 77AI。源码版 Compose 默认读取前者。若已单独修改后者，在 `.env` 设置 `GATEWAY_CONFIG=config.live.json` 后执行 `docker compose up -d --force-recreate`。直接启动时以 `-config` 指定所需文件。两份配置都不包含密钥。

OrcaRouter 免费档已通过普通、流式和限流切换测试。如果遇到 `429 err_free_access_denied`，请在创建该密钥的工作区所有者账号下打开「设置 → 账户 → 账号关联」，核对已绑定的 GitHub 账号是否满足[免费资格要求](https://docs.orcarouter.ai/zh/routing/free-models)。等待限流窗口重置无法解决资格问题。该渠道在本配置中只接收不超过 12,000 字节的请求，单次提示词仍须符合服务商限制。
