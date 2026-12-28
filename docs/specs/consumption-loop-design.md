# MewEdge 消费闭环设计规格（P0 + P1）

Status: Accepted — P0-1/P0-2/P0-3 与 P1 已实施，可调项配置化（2026-12-24）
Date: 2026-12-24
关联文档：`docs/specs/account-system-design.md`（Accepted，阶段 A–D 已实施）、`docs/specs/meow-billing-p1.md`、`docs/specs/meow-billing-p2-plan.md`、`docs/runbooks/billing.md`

## 1. 目标与范围

贡献侧、账号侧与运营侧已闭环，官网「双重身份：闲置算力贡献积分可在平台内使用」目前只做到读侧聚合。本规格定义 **P0 消费闭环** 的三项必需能力，使一个自然人可以：

1. 通过自助签发的消费凭证，用标准 Clash/Mihomo 客户端经网关拨号并产生可计费流量；
2. 把同一主体下已成熟的贡献可用积分，划转为该消费凭证的可用额度；
3. 在 `/portal` 获取可用的连接配置并查询余额与用量，凭证可随时轮换/吊销。

### 1.1 非目标（明确不做）

- 不做充值、购买、订单、支付、提现、兑换现金或积分转让（与官网合规口径一致）。
- 不对普通用户引入 OTP、密码注册或邮箱/短信登录；消费凭证密码为系统生成的高熵随机串，用户不自设密码。
- 不做邀请返积分或多级分销；不做消费端套餐售卖。
- 不重写账本 WAL、账本账户 ID 或身份图谱不变量。

**口径决策（2026-12-24）**：访谈提纲 `docs/specs/consumption-loop-decision-interview.md` 所列待拍板项不再阻塞实施——全部采用本规格默认值，并把可调整项收敛为 `billing.consumption.*` 与 `billing.account.max_consumer_credentials` 配置（见 §11）；安全不变量 C1–C8 不可通过配置关闭。

## 2. 原始断点与当前状态

| 原始断点 | 当前状态 |
|---|---|
| **消费凭证与网关鉴权不通** | **P0-1 已实施**：`cred_<36hex>` 签发同时一次性下发 `ps_<32hex>` 代理密码；账号库保存带 HMAC 密钥的 `proxy_pass_digest` 与入站派生 `inbound_digest`；通过 ingest 授权同步与 `meow_common::consumer_auth` 进程内快照把「用户名 → 入站摘要 → 权威 `credential_hash`」推送到网关与入站鉴权。 |
| **贡献积分无法变成消费额度** | **P0-2 已实施**：`Ledger::transfer` 单 WAL 帧原子划转、`POST /api/v1/account/transfers` 同主体限额划转、`GET /api/v1/account/wallet` 划转双向分录与 `counterparty`。 |
| **消费端无配置与用量入口** | **P0-3 已实施**：`GET /api/v1/account/connection` 返回入口、端口、凭证列表与 Clash/Mihomo 模板（绝不明文返回 `proxy_pass`）；`GET /api/v1/account/usage?days=7` 按 UTC 日聚合 `Capture` 消费积分与计费字节；`POST .../rotate` 与 `DELETE /api/v1/account/credentials/{credential_hash}` 触发一次性密码弹窗或吊销通知；`/portal` 已接入连接配置、用量、通知、对账与自助邀请分区。 |

授权同步复用既有 ingest 通道：`meow-controller/src/billing.rs` 的 `sync_gateway_authorization` 在进程内推送可调度 edge 集合与域名黑名单，`meow-iroh/src/remote_billing.rs` 由远端网关轮询 `GET /api/v1/billing/ingest/edges/authorized`；P0-1 扩展同一通道下发 `GET /api/v1/billing/ingest/consumer-credentials`，不另起一套控制面。

## 3. 设计不变量

继承 `account-system-design.md` 的 A1–A7，并新增：

| 编号 | 不变量 |
|---|---|
| C1 | 账本账户 ID 不变：`provider:<owner_id>`、`consumer:<credential_hash>`；凭证标识只允许 `cred_<hex>`，且代理用户名中的凭证段必须不含 `-`（避免与 `targeting::parse_username` 的分段语法冲突）。 |
| C2 | 消费凭证的**明文代理密码**只在签发/轮换响应中返回一次；账号库存 `credential_hash`、带 `hmac_secret` 的 `proxy_pass_digest` 与用于网关验密的域分离 `inbound_digest`（256-bit 随机密码的 SHA-256，离线不可枚举）；WAL、审计、日志、Prometheus 只存/展示 `credential_hash`，绝不落明文；ingest 授权同步只下放入站摘要，不下发 HMAC 摘要或 HMAC 密钥。 |
| C3 | 划转只在**同一 `subject_id`** 内发生，且只划转源账户 `available = balance - hold - pending`；不得动用 `hold` 或 `pending` 积分。 |
| C4 | 每笔账本变更原子落一个 WAL 帧，满足 `sum(amount) == 0`；有手续费时满足 `debit = credit + fee`，不凭空产生或销毁积分。 |
| C5 | 划转与消费结算幂等；`reserve`/`finalize` 仍使用同一 `trace_id` 作为幂等键。 |
| C6 | 消费凭证撤销/轮换后，进程内网关立即拒绝；远端网关最迟 1 个轮询周期收敛，且控制器 `reserve` 对凭证授权集做二次校验，杜绝超期缓存产生未授权扣费。 |
| C7 | 消费结算命中 `same_subject` 时仍 `release_for_risk("risk:same_subject")`：消费侧冻结释放、贡献侧不记分；划转本身不绕过该检查。 |
| C8 | 静态 `authentication:` 用户、旧 `cred_<8hex>` 账本账户与既有 WAL 全量向后兼容，无需数据迁移。 |

## 4. 端到端链路

```text
[桌面 GUI 入网] ──join──> 自动建账号 + dev- 设备凭证 + provider:<owner_id>
                                     │
                      pair- 一次性配对码（换机/浏览器）
                                     ▼
[/portal] ──POST /api/v1/account/credentials──> cred_<36hex> + proxy_pass（仅展示一次）
                                     │  risk.link(subject_id, "credential", cred_<36hex>)
                                     │  同步消费凭证授权集（用户名→密码摘要→credential_hash）
                                     ▼
[/portal] ──POST /api/v1/account/transfers──> provider:<owner_id> -amount
                                     │                  consumer:<cred_<36hex>> +amount
                                     │                  （同一 WAL 帧，仅可用积分）
                                     ▼
[Clash/Mihomo] ──username=cred_<36hex>[-region-xx], password=proxy_pass──> 网关入站鉴权
                                     │  查授权集 → 得到 credential_hash（禁止本地二次哈希）
                                     ▼
[residential-pool] ──reserve(trace_id, credential_hash)──> 控制器校验授权集 + 可用积分
                                     │  拨号 → 流量 → BillingEvent(trace_id, credential_hash, edge_id, bytes)
                                     ▼
[finalize] ──debit = credit + fee──> consumer:<cred_<36hex>> 扣减
                                      provider:<edge_owner> 记贡献分（或 risk:same_subject 释放）
```

## 5. P0-1：消费凭证接入网关鉴权

### 5.1 凭证标识与用户名口径

| 字段 | 生成与存储 | 用途 |
|---|---|---|
| `credential_hash` | `cred_<36 lowercase hex>`，由 `generate_consumer_credential_hash()` 生成，账号库与 `IdentityGraph` 存明文标识（它本身不可逆） | 账本账户 `consumer:<credential_hash>` 后缀、授权映射主键、审计与 Prometheus 标签 |
| `proxy_user` | 等于 `credential_hash`（纯 hex 无 `-`），客户端可追加 targeting 后缀如 `cred_<36hex>-region-us` | 代理用户名，与既有 `targeting::parse_username` 语法兼容 |
| `proxy_pass` | `ps_<32 lowercase hex>` 随机 256-bit，仅在签发/轮换时返回一次；账号库存 `HMAC-SHA256(billing.account.hmac_secret, "consumer-proxy-pass\0" \|\| proxy_pass)` 与 `SHA-256("meow-consumer-inbound\0" \|\| proxy_pass)` | 代理密码，不落明文、不进日志 |

`bound` 模式（绑定平台已签发的外部 `cred_<hex>`，见阶段 D）不生成代理密码，仅用于统一视图与自交易风控；只有 `self_issued` 凭证具备可拨号能力。

### 5.2 账号库模型扩展

`ConsumerCredential` 新增字段（全部 `#[serde(default)]`，旧 `accounts.json` 无回归）：

```rust
pub struct ConsumerCredential {
    pub account_id: String,
    pub credential_hash: String,       // cred_<36hex>
    pub label: String,
    pub source: String,                // "self_issued" | "bound"
    pub created_ts_ms: u64,
    #[serde(default)]
    pub proxy_pass_digest: Option<String>, // 带 hmac_secret 的落盘摘要，仅 self_issued 有值
    #[serde(default)]
    pub inbound_digest: Option<String>,    // 域分离 SHA-256，供网关验密
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub disabled_ts_ms: Option<u64>,
}
```

`AccountState.consumer_auth_version` 在 `prepare_for_persist` 中随凭证集合变化单调递增，作为授权快照 `version`。

### 5.3 授权同步通道

扩展既有 ingest 授权通道，鉴权仍用 `billing.ingest_token`（独立 `AuthStore`，与 RBAC 令牌隔离）：

**新端点**：`GET /api/v1/billing/ingest/consumer-credentials`

```json
{
  "version": 17,
  "issued_ts_ms": 1798100000000,
  "credentials": [
    {
      "credential_hash": "cred_<36hex>",
      "proxy_user": "cred_<36hex>",
      "inbound_digest": "<domain-separated-sha256-hex>",
      "disabled": false
    }
  ]
}
```

- 只下发密码**入站摘要**，不下发明文、HMAC 摘要或 HMAC 密钥；`version` 为单调递增版本号。
- 控制器侧 `ControllerAccountStore` 在 `load_from_disk()` 与每次 `update()` 持久化 `accounts.json` 成功后，调用 `meow_common::consumer_auth::set_consumer_auth(Some(snapshot))`。所有会改变凭证集合的操作（签发、轮换、吊销、账号注销）都**先持久化成功，再推送授权集**；`billing.consumption.enabled: false` 时关闭推送并清空进程内快照。
- 远端网关在 `RemoteBillingSink` 的维护线程中按 `MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS`（默认 5000 ms，下限 1000 ms）拉取该端点，原子替换 `meow_common::consumer_auth` 进程内快照；解析失败时按 `MEOW_BILLING_AUTH_FAIL_CLOSED`（未设置则继承 `MEOW_BILLING_FAIL_CLOSED`，默认 `false`）降级：保留上一版快照并告警，或标记 `fail_closed` 拒绝消费拨号。
- **二次校验（C6）**：`BillingIngestState` 注入 `Arc<dyn AccountStore>`，`POST /api/v1/billing/ingest/reserve` 在写账本前对 `source == "self_issued"` 的凭证校验 `credential_hash` 是否处于活跃授权集；若已吊销/禁用，直接返回 409 `credential_revoked`。因此远端网关即使缓存尚未收敛，也不会产生未授权的冻结或扣费；`bound` 凭证与静态 `authentication:` 用户维持 C8 兼容路径。

### 5.4 网关入站鉴权与计费口径

- `AuthConfig::authenticate_inbound`（`meow-common`）由 `meow-listener` 的 HTTP/SOCKS5 入站调用：先校验静态 `authentication:` / `AuthHardening`，再用 `meow_common::consumer_auth::verify_consumer_auth` 按 `(proxy_user, inbound_digest)` 常量时间比对热更新授权集；两者共享来源白名单、失败限流与成功/失败计数。命中后 `Metadata.in_user` 保留原始 `username`（含 `-region-xx` 等 targeting 后缀），保持 `IN-USER` 规则匹配不变。
- `targeting` 解析：授权集按 `proxy_user` 最长前缀匹配（如 `cred_<36hex>` 命中 `cred_<36hex>-region-us`），`pool.rs` 通过 `resolve_credential_hash` 取出权威 `credential_hash`；**禁止再对用户名调用 `billing::credential_hash()` 本地二次哈希**。仅当消费授权快照未启用时，才保留旧静态用户 `SHA-256` 前 8 位的 legacy 路径（C8）。
- `pool.rs` 的 `quota_credential` 与 `reserve` 统一使用解析出的 `credential_hash`；`consumer:<credential_hash>` 与 `/api/v1/account/wallet` 中 `consumers[]` 完全一致。
- 入站鉴权通过 ≠ 有积分：`reserve` 仍按 `available < hold_amount` 拒绝（`BillingError::InsufficientPoints` → 拒绝拨号），`Suspended` / `RiskRejected` 同样拒绝；`AuthHardening` 的失败限流与来源白名单继续生效。

## 6. P0-2：贡献积分 → 消费额度划转

### 6.1 账本分录

`ledger.rs` 新增 `EntryKind::Transfer`（默认 `EntryState::Mature`）与可选的 `EntryKind::TransferFee`，以及 `Ledger::transfer`：

```rust
pub fn transfer(
    &self,
    from_provider: &str,   // "provider:<owner_id>"
    to_consumer: &str,     // "consumer:<cred_<36hex>>"
    amount: i64,
    fee: i64,
    event_id: &str,        // "xfer:<idempotency_key>"
    ts_ms: u64,
) -> Result<TransferReceipt, BillingError>
```

- 无手续费时一个 WAL 帧写两条分录：`from_provider -amount`、`to_consumer +amount`；`sum == 0`。
- 有手续费时写三条：`from_provider -amount`、`to_consumer +(amount - fee)`、`platform +fee`；满足 `debit = credit + fee`。
- `Transfer` 不计入 `total_earned` / `today_contributed`（现有统计只汇总 `EntryKind::Credit`），避免把内部划转误算为新增贡献。
- 幂等：新增 `transfers: HashMap<String, TransferReceipt>`（按 `event_id` 索引，WAL 回放时重建）；重复 `event_id` 返回首次回执，不重复记账。

### 6.2 校验顺序（fail-closed）

1. `amount > 0`、`fee >= 0`、`amount > fee`，单次不超过 `billing.consumption.max_per_tx`（默认 10,000 分）、当日累计不超过 `billing.consumption.max_per_day`（默认 50,000 分）；手续费按 `billing.consumption.fee_bps` 计算（默认 0，平台内消费不收手续费）。
2. `from_provider` 必须等于请求账号的 `provider:<owner_id>`，`to_consumer` 的 `credential_hash` 必须属于该账号 `account_id` 且已 `risk.link` 到同一 `subject_id`、未 `disabled`。
3. 源账户 `available = balance - hold - pending >= amount`；不足返回 409 `insufficient_points`，**不得动用 `pending` 或 `hold`**。
4. 两个账户状态均非 `Suspended`，账本未 poisoned。
5. 全部校验通过后原子提交一个 WAL 帧；提交失败回滚内存 `seq` 与状态，返回 5xx。

### 6.3 用户接口与规则口径

`POST /api/v1/account/transfers`（持 `acc-`，且已同意当前条款）：

```json
// 请求
{ "credential_hash": "cred_<36hex>", "amount": 500, "idempotency_key": "<uuid>" }
// 响应
{ "transfer_id": "xfer:<uuid>", "from": "provider:<owner_id>", "to": "consumer:<cred_<36hex>>",
  "amount": 500, "fee": 0, "provider_available": 1200, "consumer_available": 500 }
```

- **不可撤回**：划转完成即生效，不设撤回窗口；误操作只能由运营按申诉流程 `Ledger::adjust` 冲正并写审计。产品条款须写明「积分仅限平台内使用、不可转让、不可兑换现金、划转不可撤回」。
- `GET /api/v1/account/wallet` 的合并流水中同时体现 `kind: "transfer"` 的正负双向分录（`side` 为 `provider`/`consumer`，附 `counterparty`），总额仍与账本逐条一致。
- **自交易不计分**：划转后的消费若经同一自然人的 edge 转发，`finalize` 的 `same_subject` 仍命中并释放 hold（`risk:same_subject`），消费侧不扣实际积分、贡献侧不记分；划转动作本身是内部账户转移，不受 `same_subject` 拦截。

## 7. P0-3：消费端配置签发与用量查询

### 7.1 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/v1/account/connection` | 返回 `configured`、`endpoint`、`port`、`consumption_enabled`、`clash_template`（含 `<proxy_pass>` 占位符）、`credentials`（含 `proxy_user`、`can_dial`、`available_points`）与 `notice`；**不返回明文密码** |
| `POST` | `/api/v1/account/credentials` | 既有接口扩展：`self_issued` 时额外一次性返回 `proxy_user` 与 `proxy_pass`（明文，仅此一次）；`bound` 时不返回密码 |
| `POST` | `/api/v1/account/credentials/{credential_hash}/rotate` | 轮换 `proxy_pass`，旧密码立即失效并返回新明文一次；同步授权集并推送 `credential_rotated` 站内通知 |
| `DELETE` | `/api/v1/account/credentials/{credential_hash}` | 吊销凭证：`disabled = true`，同步授权集使进程内网关立即拒绝；账本历史流水与余额保留，推送 `credential_revoked` 站内通知 |
| `GET` | `/api/v1/account/usage?days=` | 按 UTC 日聚合所有活跃消费凭证的 `Capture` 扣减（`points`、`billable_bytes`、`sessions`），默认 7 天、上限 90 天；仅返回本账号数据 |

所有接口要求有效 `acc-` 会话与当前条款版本（`require_account(..., true)`），拒绝 `wlt-`/`dev-`/运营 RBAC 令牌；不支持通过 URL 查询参数传递明文密码。

### 7.2 客户端配置模板

`/portal`「获取连接配置」以一次性弹窗展示 `proxy_pass`（一键复制、关闭即销毁明文，与 `pair-` 一致），并给出 Clash/Mihomo 片段，入口地址由部署配置提供、不硬编码：

```yaml
proxies:
  - name: "MewEdge-消费"
    type: http
    server: "<platform-endpoint>"
    port: <port>
    username: "cred_<36hex>"          # 可追加 -region-us 等 targeting 后缀
    password: "<proxy_pass>"          # 仅展示一次
```

文案须与官网一致：不承诺出口 IP、不承诺解锁或匿名、积分仅限平台内使用不可兑换现金。

## 8. 接口清单汇总

| 方法 | 路径 | 作用域 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/billing/ingest/consumer-credentials` | ingest token | 已实现（P0-1） |
| `POST` | `/api/v1/billing/ingest/reserve` | ingest token | 已实现：活跃凭证授权集二次校验（P0-1） |
| `POST` | `/api/v1/account/transfers` | `acc-` + 条款 | 已实现（P0-2） |
| `GET` | `/api/v1/account/connection` | `acc-` + 条款 | 已实现（P0-3） |
| `GET` | `/api/v1/account/usage?days=` | `acc-` + 条款 | 已实现（P0-3） |
| `GET` | `/api/v1/account/statements?days=` | `acc-` + 条款 | 已实现（P1 用户侧对账） |
| `POST` | `/api/v1/account/statements/dispute` | `acc-` + 条款 | 已实现（P1 争议窗口） |
| `GET` | `/api/v1/account/notifications` | `acc-` + 条款 | 已实现（P1 站内通知） |
| `POST` | `/api/v1/account/notifications/read-all` | `acc-` + 条款 | 已实现（P1） |
| `POST` | `/api/v1/account/notifications/{notification_id}/read` | `acc-` + 条款 | 已实现（P1） |
| `GET` / `PUT` | `/api/v1/account/notifications/preferences` | `acc-` + 条款 | 已实现（P1 订阅偏好） |
| `GET` | `/api/v1/account/announcements` | `acc-` + 条款 | 已实现（P1 版本化公告与生效条款） |
| `GET` / `POST` | `/api/v1/account/invites` | `acc-` + 条款 | 已实现（P1 自助邀请额度与签发） |
| `GET` / `POST` | `/api/v1/billing/announcements` | 运营 viewer / admin | 已实现（P1 条款/规则/公告发布） |
| `POST` | `/api/v1/billing/announcements/{version}/activate` | 运营 admin | 已实现（P1 提前激活） |
| `POST` | `/api/v1/account/credentials` | `acc-` + 条款 | 已实现：一次性返回 `proxy_user`/`proxy_pass`（P0-1） |
| `POST` | `/api/v1/account/credentials/{credential_hash}/rotate` | `acc-` + 条款 | 已实现（P0-1） |
| `DELETE` | `/api/v1/account/credentials/{credential_hash}` | `acc-` + 条款 | 已实现（P0-1） |
| `GET` | `/api/v1/account/wallet` | `acc-` + 条款 | 已实现：划转双向分录与 `counterparty`（P0-2） |

## 9. 安全、隐私与错误码

- 明文 `proxy_pass` 仅出现在签发/轮换 HTTP 响应体；不写 `accounts.json`、WAL、审计 `diff`、日志或 Prometheus。账号库存带 `hmac_secret` 的 `proxy_pass_digest` 与域分离 `inbound_digest`；ingest 同步只传 `inbound_digest`，入站比对使用常量时间。
- 运营 `/console` 只展示 `credential_hash`、`label`、`source`、启停与创建时间，不展示任何密码或摘要。
- 账号注销时同步吊销全部消费凭证并推送授权集；审计仅记 `account_id` 与 `credential_hash`。

| 错误码 | HTTP | 触发条件 |
|---|---|---|
| `invalid_credential_hash` | 400 | 非 `cred_<hex>` 或代理用户名凭证段含 `-` |
| `credential_subject_conflict` | 409 | 绑定已被其他 `subject_id` 关联的凭证 |
| `credential_revoked` | 409 | `reserve` 时凭证已吊销/禁用（含远端缓存未收敛） |
| `insufficient_points` | 409 | 源账户 `available` 不足划转，或消费侧 `available < hold` |
| `transfer_limit_exceeded` | 429 | 单次/每日划转限额触顶 |
| `terms_required` | 403 | 条款版本升级后未重确认 |
| `duplicate_transfer` | 200 | 幂等键重复，返回首次回执 |

## 10. 端到端验收场景

```text
1. 设备 A 入网 join → 自动建账号与 provider:<owner_id>，产生已成熟可用积分 1000。
2. 浏览器用 pair- 配对，接受条款 → POST /api/v1/account/credentials 得到 cred_<36hex> 与 proxy_pass（仅一次）。
3. GET /api/v1/billing/ingest/consumer-credentials 可见该 cred_<36hex> 与密码摘要，无明文。
4. POST /api/v1/account/transfers 划转 400 分；重复相同 idempotency_key 不重复记账；
   尝试划转 10000 分（超过 available）返回 409 insufficient_points；pending/hold 不可划转。
5. Clash 以 username=cred_<36hex>、password=proxy_pass 拨号，经 residential-pool 成功转发；
   reserve 使用 consumer:<cred_<36hex>>；finalize 扣消费分，给设备 B 的 provider:<owner_B> 记贡献分。
6. 用同一自然人名下的 edge 自连：finalize 命中 risk:same_subject，消费 hold 释放、双方不记分。
7. DELETE /api/v1/account/credentials/{credential_hash} 后：进程内网关立即拒绝拨号；
   远端网关携带旧缓存拨号时，控制器 reserve 返回 credential_revoked；rotate 后旧密码同样失效。
8. /portal 统一钱包显示划转与消费双向明细、可用余额与按日用量；390px 九分区无横向溢出。
9. 申诉结案、凭证轮换/吊销、条款升级与公告发布均向活跃账号投递站内通知；用户可整体关闭或按类别静音，但 `403 terms_required` 不受影响。
10. 用户侧按 UTC 日查看贡献/消费/划转/手续费/人工调整对账，在争议窗口内提交 `statement_dispute` 工单；超窗返回 409。
11. 老用户按每日/累计/账号年龄限额生成一次性 `inv-` 邀请码（不返积分、不设多级分销）；运营发布带过渡期的条款版本，提前激活后未确认账号被拦截。
```

自动化测试清单（P0-1/P0-2/P0-3 + P1 已补齐）：
- `meow-common`: `consumer_auth::tests::longest_prefix_resolution_and_constant_time_verification`、`auth::tests::inbound_auth_accepts_static_and_consumer_credentials_with_targeting`；
- `meow-billing`: `transfer_atomic_conservation_and_idempotency_and_wal_replay`、`transfer_rejects_pending_until_maturity`、`transfer_does_not_consume_source_hold`、`transfer_still_blocks_self_trade_points`、`consumer_credential_auth_sync_and_revocation`（签发→授权同步→划转→reserve→轮换/吊销联合验收）；
- `meow-iroh`: `remote_sink_polls_consumer_credentials_and_installs_auth`（远端授权同步与收敛）；
- `meow-billing`: `connection_usage_statements_and_dispute_window`、`notifications_preferences_and_appeal_resolution_delivery`、`announcement_transition_terms_reaccept_and_notifications`、`self_service_invite_quota_and_anti_abuse`（P0-3 + P1 集成验收）；
- `meow-controller` / 前端：`portal_ui_test.cjs`（17 项）、`console_ui_test.cjs`（7 项），以及 390px 九分区 / 十一分区无头浏览器实测（一次性密码弹窗、通知偏好、结算争议、自助邀请、条款发布与提前激活）。

## 11. 配置化口径（按默认定稿，可调）

所有新增配置沿用现有 `billing:` 嵌套、`snake_case` 与 `#[serde(deny_unknown_fields)]` 风格；省略时使用下表默认值，不配置即可按规格默认行为上线。

```yaml
billing:
  enabled: true
  ingest_token: <secret>                 # 既有，ingest 授权同步鉴权
  account:
    hmac_secret: <secret>                # 既有，联系方式与代理密码摘要 HMAC 密钥
    max_consumer_credentials: 10         # 每账号消费凭证上限
  consumption:
    enabled: true                        # 消费总开关（灰度/回滚用）
    max_per_tx: 10000                    # 单次划转上限（分）
    max_per_day: 50000                   # 每日划转上限（分）
    fee_bps: 0                           # 划转手续费（基点）
    auth_refresh_interval_ms: 5000       # 远端网关授权同步间隔
    auth_fail_closed: false              # 同步失败时的消费拨号降级策略
    portal_endpoint: null                # 客户端连接入口域名，由部署注入
    portal_port: 443                     # 客户端连接入口端口
  experience:
    dispute_window_days: 7               # 用户侧结算争议窗口（UTC 天）
    self_invite_daily_limit: 3           # 自助邀请每日上限
    self_invite_total_limit: 20          # 自助邀请累计上限
    self_invite_min_account_age_ms: 86400000  # 账号最小年龄（24 小时）
    self_invite_gateway_id: null         # 自助邀请 bootstrap 使用的 64-hex gateway_id
```

| 配置项 | 默认值 | 对应访谈问题 | 消费方 / 生效方式 |
|---|---|---|---|
| `billing.account.max_consumer_credentials` | `10` | Q11 | 控制器 `AccountConfig`；签发/绑定时校验，启动时加载 |
| `billing.consumption.enabled` | `true` | Q12 | 控制器 + 网关；`false` 时拒绝新划转与消费拨号（`503 consumption_disabled`），贡献侧、账号查询与凭证吊销不受影响 |
| `billing.consumption.max_per_tx` | `10000` | Q1 | 控制器 → `Ledger::transfer` 策略，启动时加载 |
| `billing.consumption.max_per_day` | `50000` | Q1 | 同上，按 UTC 日累计 |
| `billing.consumption.fee_bps` | `0` | Q2 | 同上，`fee = amount * fee_bps / 10000` 向下取整 |
| `billing.consumption.auth_refresh_interval_ms` | `5000` | Q4 | 网关 `MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS` → `RemoteBillingConfig.auth_refresh_interval`；启动加载，下限 1000 ms 防止击穿 ingest |
| `billing.consumption.auth_fail_closed` | `false` | Q5 | 网关 `MEOW_BILLING_AUTH_FAIL_CLOSED` → `RemoteBillingConfig.auth_fail_closed`（未设置则继承 `MEOW_BILLING_FAIL_CLOSED`）；`false` 保留上一版快照 + 告警，`true` 同步失败即拒绝消费拨号 |
| `billing.consumption.portal_endpoint` / `portal_port` | `null` / `443` | Q6 | 控制器注入 `/api/v1/account/connection` 响应，不硬编码客户端配置 |
| `billing.experience.dispute_window_days` | `7` | Q10 | `/api/v1/account/statements` 与 `statements/dispute`；`1..=90` |
| `billing.experience.self_invite_daily_limit` | `3` | P1 | `/api/v1/account/invites` 每日自助邀请上限；`1..=100` |
| `billing.experience.self_invite_total_limit` | `20` | P1 | 账号累计自助邀请上限；`>= daily_limit` 且 `<= 1000` |
| `billing.experience.self_invite_min_account_age_ms` | `86400000` | P1 | 账号需使用满 24 小时才允许自助邀请 |
| `billing.experience.self_invite_gateway_id` | `null` | P1 | 自助邀请 bootstrap 的 64-hex edge id；未配置时返回 `invite_bootstrap_unavailable` |

**启动校验**：`max_per_tx > 0`、`max_per_day >= max_per_tx`、`0 <= fee_bps < 10000`、`auth_refresh_interval_ms >= 1000`，以及 `billing.experience.validate()` 的全部范围检查。配置变更走现有配置重载或重启流程，不承诺热更新。

**不通过配置开关的口径（安全与产品不变量）**：
- `reserve` 对活跃凭证授权集的二次校验始终启用（C6），不提供关闭选项；进程内授权推送在吊销/轮换响应返回前完成。
- 划转不可撤回（Q3）：不设自助撤回窗口；误操作走申诉 + admin `Ledger::adjust` 冲正。
- 协议与 targeting（Q7）：沿用既有 listeners 与 `targeting` 配置，不新增消费专用开关；首期默认 Mixed/HTTP + TCP + targeting 后缀。
- 多实例拓扑（Q8）：每个网关实例配置 `endpoint` / `token` 指向控制器并拉取同一授权集，无额外协议。
- 条款表述（Q9）：通过条款文本与 `CURRENT_PLATFORM_TERMS_VERSION` 版本升级落地，不做运行时豁免开关；升级后 `403 terms_required` 强制重确认。
- 争议窗口与冲正审批（Q10）：争议窗口由 `billing.experience.dispute_window_days` 配置，冲正仍沿用 admin RBAC 与申诉工单，不开放用户自助冲正。

## 12. 实施顺序与后续依赖

**实施顺序**：P0-2 账本划转 + 消费配置注入（**已实施**）与 P0-1 授权同步 + 入站鉴权（**已实施**，两者合并为一个交付任务，联合验收场景 1–7）→ P0-3 配置/用量接口与 `/portal` 界面（**已实施**，完成场景 8）→ P1 站内通知、用户侧对账与争议窗口、版本化条款发布、自助邀请（**已实施**，完成场景 9–11，`/portal` 与 `/console` 均已接入）→ 通过 `billing.consumption.enabled` 灰度放量。配置落点见 `docs/specs/consumption-config-change-note.md`。

**P1 数据模型与不变量**：`accounts.json` 新增 `notifications`、`notification_prefs`、`announcements`、`self_invite_issuances` 四个 `#[serde(default)]` 集合，向后兼容；通知上限 200 条、公告 50 条、邀请记录 500 条。条款版本仅在 `effective_ts_ms <= now` 后生效，过渡期内旧条款仍有效；提前激活会向活跃账号推送 `terms_updated` / `announcement` 通知。站内通知不依赖短信、邮件或 OTP，关闭通知不影响 `terms_required` 与申诉处理。

**上线前仍为物理待办**：生产 FQDN/TLS 证书（`docs/specs/launch-readiness-checklist.md` SEC-04）、`portal_endpoint` 正式域名与端口、`self_invite_gateway_id` 正式 edge id、条款补充表述的法务复核；不依赖访谈会议排期。

**与 P2 的衔接**：P2 的三平台安装包与自动更新签名校验、WAL 与 0600 状态文件备份恢复演练、正式域名/TLS 与运营主体及投诉渠道公示，在同一条消费链路上展开。
