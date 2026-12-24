# P0 消费闭环配置口径变更说明（同步开发）

Status: 已定稿，P0-1 + P0-2 合并任务、P0-3 与 P1 已实施 — 对应 `docs/specs/consumption-loop-design.md`（Accepted，提交 `38e36441`）
Date: 2026-12-24
受众：控制器 / 账本 / 网关 / 门户研发、运维

> **实施进度**：P0-2 与 P0-1 已合并落地并联合验收；P0-3（`GET /api/v1/account/connection`、`GET /api/v1/account/usage` 与 `/portal` 连接配置/用量界面）与 P1（站内通知、用户侧对账与争议窗口、版本化条款发布、自助邀请及 `/portal`、`/console` 界面）均已实施。

## 1. 变更摘要

**背景**：P0 消费闭环访谈提纲 Q1–Q12 的待拍板项不再阻塞实施，全部采用规格默认值，并把可调整项收敛为一组配置（规格 §11）。

**变更内容**：
1. `billing.account` 新增 `max_consumer_credentials`，把当前硬编码常量 `MAX_CONSUMER_CREDENTIALS = 10`（`crates/meow-billing/src/account.rs:30`）提升为可配置项。
2. `billing` 下新增 `consumption` 配置块，共 7 个字段：消费总开关、划转单次/每日限额与手续费、远端授权同步间隔与失败降级、客户端连接入口与端口。
3. 明确**不通过配置开关**的口径：安全不变量 C1–C8、划转不可撤回、`reserve` 二次校验、条款版本升级强制重确认。

**不受影响**：贡献侧入网/结算、账号体系阶段 A–D、登录会话吊销、静态 `authentication:` 用户与既有 WAL 均无需迁移。

## 2. 配置口径一览（规格表达）

```yaml
billing:
  enabled: true
  ingest_token: <secret>                 # 既有，ingest 授权同步鉴权
  account:
    hmac_secret: <secret>                # 既有，联系方式与代理密码摘要 HMAC 密钥
    max_consumer_credentials: 10         # 新增：每账号消费凭证上限
  consumption:                           # 新增：消费闭环配置块
    enabled: true                        # 消费总开关（灰度/回滚）
    max_per_tx: 10000                    # 单次划转上限（分）
    max_per_day: 50000                   # 每日划转上限（分，UTC 日）
    fee_bps: 0                           # 划转手续费（基点）
    auth_refresh_interval_ms: 5000       # 远端网关授权同步间隔（毫秒）
    auth_fail_closed: false              # 授权同步失败时的消费拨号降级
    portal_endpoint: null                # 客户端连接入口域名，部署注入
    portal_port: 443                     # 客户端连接入口端口
  experience:                            # 新增：P1 体验与防刷配置块
    dispute_window_days: 7               # 用户侧结算争议窗口（UTC 天）
    self_invite_daily_limit: 3           # 自助邀请每日上限
    self_invite_total_limit: 20          # 自助邀请累计上限
    self_invite_min_account_age_ms: 86400000  # 账号最小年龄（24 小时）
    self_invite_gateway_id: null         # 自助邀请 bootstrap 使用的 64-hex edge id
```

### 逐项定义

| 配置项 | 类型 | 默认值 | 访谈项 | 消费方 / 生效方式 |
|---|---|---|---|---|
| `billing.account.max_consumer_credentials` | `usize` | `10` | Q11 | 控制器 `AccountConfig`；`POST /api/v1/account/credentials` 签发/绑定时校验，启动时加载 |
| `billing.consumption.enabled` | `bool` | `true` | Q12 | 控制器 + 网关；`false` 时拒绝新划转与消费拨号（`503 consumption_disabled`），贡献侧、账号查询与凭证吊销不受影响 |
| `billing.consumption.max_per_tx` | `i64`（分） | `10000` | Q1 | 控制器 → `Ledger::transfer` 策略，启动时加载 |
| `billing.consumption.max_per_day` | `i64`（分） | `50000` | Q1 | 同上，按 UTC 日累计 |
| `billing.consumption.fee_bps` | `u16` | `0` | Q2 | 同上，`fee = amount * fee_bps / 10000` 向下取整 |
| `billing.consumption.auth_refresh_interval_ms` | `u64` | `5000` | Q4 | 网关 `RemoteBillingConfig`；启动加载，下限 1000 ms 防止击穿 ingest |
| `billing.consumption.auth_fail_closed` | `bool` | `false` | Q5 | 网关 `RemoteBillingConfig`；`false` 保留上一版快照并告警，`true` 同步失败即拒绝消费拨号 |
| `billing.consumption.portal_endpoint` | `Option<String>` | `null` | Q6 | 控制器注入 `GET /api/v1/account/connection` 响应，不在客户端硬编码 |
| `billing.consumption.portal_port` | `u16` | `443` | Q6 | 同上 |
| `billing.experience.dispute_window_days` | `u64` | `7` | Q10 | `/api/v1/account/statements` 与 `statements/dispute`，`1..=90` |
| `billing.experience.self_invite_daily_limit` | `usize` | `3` | P1 | 每日自助邀请上限，`1..=100` |
| `billing.experience.self_invite_total_limit` | `usize` | `20` | P1 | 累计自助邀请上限，`>= daily_limit` 且 `<= 1000` |
| `billing.experience.self_invite_min_account_age_ms` | `u64` | `86400000` | P1 | 账号需使用满 24 小时才允许自助邀请 |
| `billing.experience.self_invite_gateway_id` | `Option<String>` | `null` | P1 | 自助邀请 bootstrap 的 64-hex edge id；未配置时返回 `invite_bootstrap_unavailable` |

**启动校验（fail-closed）**：`max_per_tx > 0`、`max_per_day >= max_per_tx`、`0 <= fee_bps < 10000`、`auth_refresh_interval_ms >= 1000`，以及 `billing.experience.validate()`（争议窗口 `1..=90`、每日邀请 `1..=100`、累计上限 `>= daily_limit && <= 1000`、`self_invite_gateway_id` 须为 64 位小写十六进制）。配置变更走现有重载或重启流程，**不承诺热更新**。

## 3. 代码落点映射（实施必读）

规格 §11 用一棵 YAML 树表达全部口径，但**实际配置载体不同**，实施时按组件拆分，不要把 `consumption` 整块直接塞进某一个文件：

### 3.1 控制器：`crates/meow-controller/src/config.rs`（已实施）

- 配置文件为 **JSON**，且 `ControllerConfig` / `BillingRuntimeConfig` / `AccountConfig` 均为 `#[serde(deny_unknown_fields)]`，未知键启动即报错。
- `AccountConfig`（第 332 行）新增：
  ```rust
  #[serde(default = "default_max_consumer_credentials")]
  pub max_consumer_credentials: usize, // 默认 10
  ```
  同时把 `meow-billing/src/account_api.rs:891` 的 `MAX_CONSUMER_CREDENTIALS` 改为读取配置值，保留常量作为默认来源以兼容旧调用方。
- `BillingRuntimeConfig`（第 258 行）新增 `#[serde(default)] pub consumption: ConsumptionConfig`，新增结构体 `ConsumptionConfig`（同样 `deny_unknown_fields`），字段为 `enabled`、`max_per_tx`、`max_per_day`、`fee_bps`、`portal_endpoint`、`portal_port`；同时把 `max_consumer_credentials` 传入 `account_api` 的签发/绑定路径。
- `BillingRuntimeConfig::validate()` 追加 §2 的启动校验（`max_per_tx > 0`、`max_per_day >= max_per_tx`、`fee_bps < 10000`、`max_consumer_credentials > 0`），并通过 `ControllerConfig::validate()` 生效。
- 控制器 JSON 示例（省略号表示既有字段）：
  ```json
  {
    "billing": {
      "enabled": true,
      "ingest_token": { "env": "MEOW_INGEST_TOKEN" },
      "account": {
        "hmac_secret": { "env": "MEOW_ACCOUNT_HMAC_SECRET" },
        "max_consumer_credentials": 10
      },
      "consumption": {
        "enabled": true,
        "max_per_tx": 10000,
        "max_per_day": 50000,
        "fee_bps": 0,
        "portal_endpoint": null,
        "portal_port": 443
      }
    }
  }
  ```

### 3.2 远端网关：`crates/meow-iroh/src/remote_billing.rs`（已实施）

- `RemoteBillingConfig` 由 `from_env()` 通过 `MEOW_BILLING_*` 环境变量装配，**不是 YAML 配置文件**。
- 新增两个环境变量与字段：
  - `MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS` → `auth_refresh_interval: Duration`（默认 5000 ms，下限 1000 ms，低于下限启动报错）
  - `MEOW_BILLING_AUTH_FAIL_CLOSED` → `auth_fail_closed: bool`（未显式设置时回退继承 `MEOW_BILLING_FAIL_CLOSED`，默认 `false`）
- **与既有 `MEOW_BILLING_FAIL_CLOSED` 的关系**：既有 `fail_closed` 控制「pre-dial 授权不可用时是否拒绝拨号」，新增 `auth_fail_closed` 控制「消费凭证授权同步失败时是否拒绝消费拨号」；`false` 保留上一版快照并告警，`true` 标记 `consumer_auth_fail_closed()` 拒绝消费拨号。
- `maintenance_loop` 按 `auth_refresh_interval` 独立节流，调用 `refresh_consumer_credentials` 拉取 `GET /api/v1/billing/ingest/consumer-credentials`，原子替换 `meow_common::consumer_auth` 进程内快照。

### 3.3 账本与账号库：`crates/meow-billing`

- `Ledger::transfer` 接收 `max_per_tx` / `max_per_day` / `fee_bps` 策略参数（由控制器注入，**不要在 `meow-billing` 内硬编码限额**）。
- `POST /api/v1/account/credentials` 的 `max_consumer_credentials` 校验同样由控制器注入，常量 `MAX_CONSUMER_CREDENTIALS = 10` 仅作默认值。
- `BillingIngestState` 注入 `Arc<dyn AccountStore>` 以支撑 C6 `reserve` 二次校验；当 `credential_hash` 对应 `self_issued` 凭证但不在活跃授权集时返回 409 `credential_revoked`，`bound` 凭证与旧静态用户路径不受影响（C8）。
- `ControllerAccountStore` 在 `load_from_disk()` 与每次持久化后推送 `ConsumerAuthSnapshot`；`consumption.enabled: false` 时关闭推送并清空进程内快照。

## 4. 不可配置的口径（安全与产品不变量）

以下项**刻意不提供开关**，实施时不得新增配置绕过：

| 项 | 口径 |
|---|---|
| C1–C8 | 账本账户 ID、明文密码仅一次、`same_subject` 不记分、WAL 守恒、向后兼容等不变量 |
| `reserve` 二次校验（C6 / Q5） | 始终启用；进程内授权推送在吊销/轮换响应返回前完成，远端缓存未收敛时控制器返回 409 `credential_revoked` |
| 划转不可撤回（Q3） | 不设自助撤回窗口；误操作走申诉 + admin `Ledger::adjust` 冲正 |
| 协议与 targeting（Q7） | 沿用既有 listeners 与 `targeting` 配置，首期默认 Mixed/HTTP + TCP + `-region-xx` 后缀 |
| 多实例拓扑（Q8） | 每个网关实例配置 `MEOW_BILLING_ENDPOINT` / `MEOW_BILLING_TOKEN` 指向同一控制器，无额外协议 |
| 条款表述（Q9） | 通过 `CURRENT_PLATFORM_TERMS_VERSION` 升级与法务复核落地，升级后 `403 terms_required` 强制重确认 |
| 争议窗口（Q10） | 窗口天数由 `billing.experience.dispute_window_days` 配置；冲正仍走 admin RBAC 与申诉工单，不提供用户自助冲正 |
| 站内通知与条款生效 | 通知仅站内投放，不发短信/邮件/OTP；关闭通知不影响 `403 terms_required`；版本仅在 `effective_ts_ms <= now` 后生效 |

## 5. 兼容性与迁移

- **无需数据迁移**：`ConsumerCredential` 新增字段全部 `#[serde(default)]`，旧 `accounts.json` 可直接加载；静态 `authentication:` 用户、旧 `cred_<8hex>` 账本账户与既有 `ledger.wal` 全量兼容（C8）。
- **未知字段 fail-closed**：控制器 JSON 带 `deny_unknown_fields`，部署时对拼写错误敏感；配置模板须同步更新，建议运维先以默认值试启动。
- **灰度/回滚**：`consumption.enabled: false` 时控制器清空并停止推送进程内消费授权快照，入站消费鉴权与 `POST /api/v1/account/transfers` 均拒绝，不影响贡献侧、账号查询与凭证吊销；远端网关在下一个授权轮询周期收敛。
- **密钥复用**：`billing.account.hmac_secret` 同时用于联系方式摘要与 `proxy_pass` 摘要；**更换该密钥会导致既有代理密码与联系方式摘要失效**，需按密钥轮换流程处理，默认不换。

## 6. 开发实施清单（按依赖顺序）

| 阶段 | 模块 | 主要改动 | 验收 |
|---|---|---|---|
| **P0-2 账本划转（已完成）** | `meow-billing` + `meow-controller` | `EntryKind::Transfer`/`TransferFee`、`Ledger::transfer`（单 WAL 帧、按 `xfer:` 幂等）、`POST /api/v1/account/transfers`、消费配置注入与启动校验、`wallet` 合并流水 `counterparty` | `transfer_atomic_conservation_and_idempotency_and_wal_replay`、`transfer_rejects_pending_until_maturity`、`transfer_does_not_consume_source_hold`、`transfer_enforces_limits_and_suspended_accounts`、`transfer_api_requires_same_subject_and_writes_wallet_entries`、`transfer_still_blocks_self_trade_points`、`consumption_switch_and_policy_are_configurable`、`consumption_config_defaults_and_validation` |
| **P0-1 授权同步与入站鉴权（已完成，与 P0-2 合并验收）** | `meow-common` + `meow-billing` + `meow-controller` + `meow-iroh` + `meow-listener` | `ConsumerCredential` 双摘要与禁用字段、`GET /api/v1/billing/ingest/consumer-credentials`、控制器持久化后推送、`AuthConfig::authenticate_inbound`、`pool.rs` 权威 `credential_hash` 解析、`MEOW_BILLING_AUTH_*`、`reserve` 二次校验、凭证 `rotate`/`DELETE` | `consumer_credential_auth_sync_and_revocation`（联合验收）、`remote_sink_polls_consumer_credentials_and_installs_auth`、`longest_prefix_resolution_and_constant_time_verification`、`inbound_auth_accepts_static_and_consumer_credentials_with_targeting`；吊销后进程内立即拒绝、远端最迟 1 个同步周期收敛 |
| **P0-3 配置与用量（已完成）** | `meow-controller/static/portal.html` + `account_api` | `GET /api/v1/account/connection`、`GET /api/v1/account/usage?days=`、一次性密码弹窗与 Clash/Mihomo 片段 | 规格 §10 端到端场景 8；`connection_usage_statements_and_dispute_window`；前端静态测试与无头浏览器实测；390px 九分区无横向溢出 |
| **P1 体验与运营闭环（已完成）** | `meow-billing` + `meow-controller` + `portal.html` / `console.html` | `account_experience.rs` 四类 `#[serde(default)]` 集合、站内通知/偏好、按日对账与争议窗口、版本化公告与提前激活、自助邀请限额与防刷、`billing.experience` 配置 | 规格 §10 场景 9–11；`notifications_preferences_and_appeal_resolution_delivery`、`announcement_transition_terms_reaccept_and_notifications`、`self_service_invite_quota_and_anti_abuse`；`portal_ui_test.cjs` 17 项、`console_ui_test.cjs` 7 项；390px 九/十一分区无头浏览器实测 |

## 7. 上线前物理待办

与配置口径无关、但阻断生产放行的外部依赖：`docs/specs/launch-readiness-checklist.md` SEC-04 生产 FQDN/TLS 证书、`portal_endpoint` 正式域名与端口注入、`self_invite_gateway_id` 正式 edge id、条款补充表述（「积分仅限平台内使用、不可转让、不可兑换现金、划转不可撤回」）的法务复核。

**关联文档**：`docs/specs/consumption-loop-design.md`（规格主体）、`docs/specs/consumption-loop-decision-interview.md`（Q1–Q12 结论映射留档）、`docs/specs/account-system-design.md`、`docs/runbooks/billing.md`。
