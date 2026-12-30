# 站内积分计费运维手册（P2 收口）

适用范围：`meow-controller` 的 `billing` 段与 `meow` 内核的远程计费 sink（`MEOW_BILLING_*`）。积分仅站内闭环，不提现、不交易；P2 不涉及现金结算。

相关文档：

- 设计：`docs/specs/meow-billing-p1.md`、`docs/specs/meow-billing-p2-plan.md`（§4–§10 技术落点）
- 上线清单：`docs/specs/launch-readiness-checklist.md`（BILL-01）
- 部署样例：`deploy/controller/controller.json.example`、`deploy/controller/issue-material.sh`

## 1. 关键配置

`controller.json` 的 `billing` 段（默认 `enabled: false`）：

| 字段 | 默认 | 说明 |
|---|---|---|
| `wal_dir` | `billing` | WAL 与状态文件目录（0700/0600） |
| `sweep_interval_secs` | `60` | 过期预扣释放 + pending→mature 解冻周期 |
| `reconcile_interval_secs` | `300` | 周期对账：audit vs ledger 差异告警（P2-6） |
| `report_interval_secs` | `3600` | 日结报表任务检查周期；每个 UTC 日只发布一次（P2-6） |
| `ingest_token` | 必填才能启用 ingest | 专用网关 ingest Bearer token（`SecretRef`，与 RBAC 分离） |
| `ownership_file` / `identities_file` / `rates_file` / `authenticity_file` / `invites_file` / `accounts_file` | `wal_dir/*.json` | 归属、身份图谱、费率表、合规状态、一次性邀请码、账号与凭证持久化（0600；P3 / 阶段 A） |
| `account.hmac_secret` | 未配置（进程内零键） | 联系方式 HMAC-SHA256 摘要密钥（`SecretRef`）；生产部署应配置以保证重启后联系方式可比对 |
| `authenticity` | `require_verification: true` | 离线网络表 `network_table_file`、条款版本、目标域名黑名单 |
| `risk` | 默认整数限额 | 信任冻结期 `trust_freeze_ms`（默认 24h）、日计分/预扣上限等 |

`reconcile_interval_secs` / `report_interval_secs` 为 `0` 会在配置校验阶段拒绝。旧部署可设 `authenticity.require_verification = false` 保持 P1 行为。

## 2. 指标抓取

### 2.1 控制面账本指标

`GET /api/v1/billing/metrics/prometheus`（viewer token，`text/plain; version=0.0.4`）：

| 指标 | 类型 | 含义 |
|---|---|---|
| `meow_billing_total_debits` / `meow_billing_total_credits` / `meow_billing_platform_fees` | counter | 累计扣分 / 供给分 / 平台费 |
| `meow_billing_settled_events` / `meow_billing_entries` | counter | 已结算事件 / 分录数 |
| `meow_billing_open_reservations` | gauge | 未结预扣 |
| `meow_billing_pending_points` / `meow_billing_pending_lots` | gauge | 信任冻结中的供给分及 lot 数（P2-3/P2-6） |
| `meow_billing_matured_points` / `meow_billing_matured_lots` | counter | 已解冻供给分 / lot 数（P2-6） |
| `meow_billing_risk_rejections` | counter | 风控拒绝/释放次数 |
| `meow_billing_compliance_rejections` | counter | 不合规 edge 释放预扣次数 |
| `meow_billing_ingest_requests` / `meow_billing_ingest_failures` / `meow_billing_ingest_auth_failures` | counter | 网关 ingest 请求 / 非 2xx / 401 次数（P2-6） |
| `meow_billing_dropped_events` / `meow_billing_sink_errors` | counter | 数据面队列丢弃 / sink 故障降级（来自内核 `/api/iroh/alerts`） |
| `meow_billing_rate_version` / `meow_billing_rate_info` | gauge | 当前生效费率卡 |

### 2.2 网关侧 ingest 积压与失败

`GET /api/iroh/metrics/prometheus`（内核 API，沿用其 Bearer/来源策略）：

| 指标 | 类型 | 含义 |
|---|---|---|
| `meow_billing_ingest_pending` | gauge | 本地 spool 中待重放的操作数（ingest 积压） |
| `meow_billing_ingest_spooled_total` | counter | 因瞬态失败写入 spool 的累计次数 |
| `meow_billing_ingest_delivered_total` | counter | 直接或重放成功投递的累计次数 |
| `meow_billing_ingest_dropped_total` | counter | 永久拒绝（如 409/422）被丢弃的操作数 |
| `meow_billing_ingest_errors_total` | counter | spool 写入失败或溢出拒绝次数 |

spool 文件为追加日志（JSONL，目录 0700、文件 0600）：每条 finalize/release 追加一条 `Op` 记录并 fsync，重放/永久丢弃成功后追加批量 `Ack` 记录；积压排空或死记录达到 256 且多于活跃记录时原子压缩（排空时为空文件），因此每条操作的落盘开销与积压量无关。启动时自动截断尾部半写记录、就地迁移旧版 JSON 数组 spool，完全无法解析的文件移为 `.corrupt`。排查积压可直接查看该日志行数与文件大小。

建议告警：

- `meow_billing_ingest_pending > 100` 持续 5 分钟，或 `rate(meow_billing_ingest_errors_total[5m]) > 0`：controller 不可达 / ingest token 或 TLS 故障。
- `meow_billing_ingest_auth_failures` 持续增长：token 轮换不一致或未授权探测。
- `meow_billing_pending_points` 长期不降且 `meow_billing_matured_points` 不增：检查 `sweep_interval_secs` 与账本锁/写盘错误（日志关键字 `billing sweep/maturity`）。

## 3. 周期对账与漂移告警

- 调度：controller 启动后按 `reconcile_interval_secs` 调度（默认 5 分钟）。对账事实源为 `HttpAuditFetcher` 从各 `kernel_endpoints` 的 `GET /api/iroh/audit` + `/api/iroh/alerts` 抓取的成功且 ≥4 KiB 的 trace（`edge` 自报统计不参与）。
- 差异产生时：
  - `GET /api/v1/alerts`（viewer+）新增 `{"kind":"billing_reconcile_drift","missing":N,"extra":N,"bytes_mismatch":N}`（severity `warning`），同时写入日志 `billing reconcile drift detected`；
  - 审计动作 `billing.reconcile`，`actor=billing-reconciler`，`result=drift`，diff 仅含 expected/missing/extra/bytes_mismatch 计数；
  - **只报不自动补账**。手动排查使用 `GET /api/v1/billing/reconcile`（operator）查看完整差异列表，确认后由 admin 通过 `POST /api/v1/billing/accounts/{id}/adjust`（必填 reason）写反向冲正；调整写入 `Reversal` 分录并进入审计。
- 审计源不可达或抓取失败不会伪造差异：日志记录 `billing reconcile audit source unavailable`，周期任务跳过本轮。
- 排查顺序：
  1. 检查 `GET /api/v1/billing/reconcile` 的 `missing` / `extra` / `bytes_mismatch`。
  2. 用 `GET /api/v1/billing/events/{trace_id}` 核对已结算分录；`missing` 常见原因：settlement 队列丢弃（`meow_billing_dropped_events`）、controller 停机期间 gateway spool 尚未重放、时钟/字节事实不一致。
  3. 检查网关 `/api/iroh/metrics/prometheus` 的 `meow_billing_ingest_pending` 与 gateway 日志 `billing event spooled while controller is offline`。
  4. `extra` 通常是内核审计 ring 已淘汰旧 trace 或 audit 尚未落盘；确认非真实多记后再决定是否冲正。

## 4. 日结报表

- 周期任务：按 `report_interval_secs` 检查，每个 UTC 日对**上一个 UTC 日**生成一次报表，写日志 `billing daily close report` 并追加审计 `billing.report.daily`（`actor=billing-reporter`，`target=YYYY-MM-DD`，diff 含总量与 top 列表）。进程重启后内存去重状态清空，可能为同一日再发一次审计。
- 按需查询：`GET /api/v1/billing/reports/daily?day=YYYY-MM-DD`（viewer），省略 `day` 默认为上一个 UTC 日；非法日期返回 `400 {"error":"invalid_report_date"}`。
- 字段：`day`（UTC 天数）、`date`、`start_ts_ms`/`end_ts_ms`、`settled_events`、`total_debits`、`total_credits`、`platform_fees`（总分叉：扣分 = 供给分 + 平台费）、`matured_points`/`matured_lots`、`balanced`、`top_providers`、`top_consumers`（按积分降序、同分按 account_id 升序，最多 10 条）。
- 报表完全由该 UTC 日 `[start, end)` 内的不可变分录按 `ts_ms` 聚合（`Capture` → 扣分、`Credit` → 供给分、`PlatformFee` → 平台费、`Mature` → 解冻），无独立报表状态。重启 WAL 重放后调用同一接口得到逐字节相同的 JSON，可用于审计复核或对账复算。
- 核对恒等式：`total_debits == total_credits + platform_fees` 时 `balanced=true`；出现 `false` 说明存在异常分录，应按 §3 排查。

## 5. 冻结 / 解冻周期任务

- 与对账/报表任务同属 controller 的周期任务；`spawn_sweep` 每 `sweep_interval_secs` 执行：
  - `sweep_expired`：释放超过 TTL（`RESERVATION_TTL_MS`）仍未结算的预扣；
  - `mature_pending`：将到期的 pending 供给分写 `Mature` 分录转入可消费余额。
- 观测：`meow_billing_pending_points` / `meow_billing_pending_lots` 下降，`meow_billing_matured_points` / `meow_billing_matured_lots` 上升；日志 `matured pending provider credits`。
- 信任冻结期由 `billing.risk.trust_freeze_ms` 控制（默认 86400000；测试/灰度可调小，设为 0 关闭冻结）。新账户/新 edge 的 `Credit` 记 `pending`，`available = balance - hold - pending`；负向 `Reversal` 可扣回 pending（详见 P2 plan §7）。

## 6. 常见故障处置

| 现象 | 检查 | 处理 |
|---|---|---|
| `billing_reconcile_drift` 告警 | `GET /api/v1/billing/reconcile`、审计 `billing.reconcile`、网关 `/api/iroh/audit` 与 spool 指标 | 确认差异明细；spool 积压等待重放；确认多记/漏记后 admin `adjust` 冲正，不改自动对账为自动补账 |
| ingest 401 增长 | controller `billing.ingest_token` 与网关 `MEOW_BILLING_TOKEN(_FILE)` 是否同步轮换 | 更新 token 文件（0600）并重启相应进程；旧 token 立即失效 |
| `meow_billing_ingest_pending` 持续高 | controller 进程/HTTPS 端口、CA 证书、`meow_billing_ingest_failures`、网关日志与 spool 追加日志 | 恢复 controller 可达性；sink 会按 `MEOW_BILLING_RETRY_INTERVAL_SECS` 重放，`trace_id` 保证幂等；spool 追加/压缩失败日志 `billing spool compaction failed`，spool 满或写盘失败会丢弃该笔并计数告警（`meow_billing_ingest_errors_total`） |
| `BillingBackpressure` 告警 / `meow_billing_ingest_errors_total` 增长 | delivery 队列（8192）或 `ChannelBillingSink` 队列是否满、controller 延迟 | 排查 controller/网络延迟；可按 `MEOW_BILLING_WORKERS`（默认 4）提高交付并发并重启网关；背压丢单为“宁漏记不阻塞转发”的设计取舍 |
| 报表总量为 0 | `day` 时区是否为 UTC；事件 `end_ts_ms` 是否落在该日；`settled_events` | 用 UTC 日期重查；确认事件已完成结算而非仅预扣 |
| pending 未解冻 | `sweep_interval_secs`、`trust_freeze_ms`、账本写日志 | 检查 controller 日志 `billing sweep/maturity failed`；WAL 可写后重启进程会重放 pending lot 并继续周期解冻 |
| 风控/合规拒绝升高 | `meow_billing_risk_rejections`、`meow_billing_compliance_rejections`、合规历史与审计 `billing.compliance.*` | 按 P2 plan §7/§9 核查限额、身份图谱、edge 资格；误判由 admin `review` 恢复并留脱敏审计 |

## 7. 数据保留与安全

- 审计、合规历史和报表接口均不返回原始凭证、token 或完整出口 IP；日志禁止输出 secret。
- 状态文件（`ownership.json`、`identities.json`、`rates.json`、`authenticity.json`、`invites.json`）为 0600 原子重写；损坏或版本不符时启动 fail-closed，修复前不会带病对外服务。
- 报表与 top 列表含账号 id（`provider:{owner}` / `consumer:{credential_hash}`），仅供管控面 viewer+ 查看；对外分享前请脱敏。
- 长期指标留存：由 Prometheus/VictoriaMetrics 抓取上述两个端点；本进程仅保留有界内存/累计计数。

## 8. 一步到位入网（P3，阶段 1 后端闭环）

设计见 `docs/specs/edge-onboarding-plan.md`。用户侧从「7 步手工」收敛为「扫码/邀请码 + 一条命令」，平台侧从 5 个手工 API 收敛为「签发一个邀请码」：

1. **签发邀请码**（admin）：`POST /api/v1/billing/invites`，body 含 `owner_id`、`subject_id`、可选 `credential_hash`（把消费凭证与贡献 owner 绑到同一主体，保证 `same_subject` 自交易拦截）、`bootstrap: {gateway_id, relay_urls, consent_text, tos_url}`、`ttl_secs`（默认 3600）、`max_uses`（默认 1）。响应中的 `invite_code`（`inv-<36 hex>`）**只返回一次**；仅其 SHA-256 `code_hash` 落 `invites.json`（0600）。
2. **端上入网**（公开路由，不需要 RBAC 或 ingest token）：用户运行 `meow iroh-join <invite-url-or-code> --controller <https://cp...> --accept [--install-service]`。CLI 生成 `~/.meow/edge.key`（0600）、调用 `POST /api/v1/billing/join` 提交完整 EndpointId 与自探测出口 IP，服务端自动完成 owner 协议绑定、当前版本条款接受、身份图谱主体绑定、出口 IP 首次合规分类，返回 bootstrap 与仅限该 edge 的 `report_token`（`rpt-...`）；CLI 写入 `~/.meow/edge.json`（0600）并可安装用户级后台服务。公开 `GET /api/v1/billing/join/terms` 返回当前生效的 `agreement_version`/`terms_version`，供同意页实时展示「本次同意将记录的版本」（修改平台条款版本后立即反映）。
3. **日常运行**：`meow iroh-edge --config ~/.meow/edge.json` 零参数启动；edge 的专用 OS 线程按 300s 周期复用 `POST /api/v1/billing/ingest/edges/{edge_id}/egress` 自动上报出口 IP，使用 `report_token`（不能调用 reserve/finalize）；探测 URL 可由 `--egress-probe-url` / `MEOW_IROH_EGRESS_PROBE_URL` 覆盖。
4. **撤销与审计**：`POST /api/v1/billing/invites/{code_hash}/revoke`（admin）立即失效；审计动作 `billing.invite.issue`、`billing.invite.revoke`、`billing.edge.join`（不含明文邀请码或原始出口 IP）；`GET /api/v1/billing/invites`（viewer）只列脱敏摘要。邀请码过期/撤销/次数耗尽/身份冲突均 fail-closed，幂等重连同一 edge 允许但会轮换 `report_token`。
5. **双重身份口径**：同一用户可同时作为贡献者与消费者，用贡献积分消费**他人** edge；消费自己的 edge 命中 `risk:same_subject`，只释放预扣不计分（P2-3）。新贡献积分默认 24h pending，需在界面/说明中解释「明日可用」。

阶段 2 桌面 GUI 采用 fenestra 纯 Rust 原生框架（`/Volumes/ext-data/projects/fenestra`，无 WebView），与后台服务解耦；详见 `docs/specs/edge-onboarding-plan.md` §7。

平台官网静态入口在仓库 `platform-site/`（品牌 MewEdge，与 `website/` 的 meow-rs 文档站独立，无构建链）：包含首页、下载与安装、条款与隐私、邀请落地页 `/join/<code>` 四个页面。邀请 bootstrap 的 `tos_url` 应指向官网 `terms.html`，让客户端「打开平台条款网页」直达；邀请链接 `https://<平台域名>/join/inv-<36 hex>` 由静态托管侧把 `/join/*` 改写到 `join.html`（页面会从路径读取邀请码并用 `<base>` 锚回站点根）。部署、改写示例与域名待办见 `platform-site/README.md`。

### 平台运营后台（`/console`）

`meow-controller` 随二进制内置单文件静态页面（`crates/meow-controller/static/console.html`，`src/console.rs` 以 `include_str!` 打包并在 `/console`、`/console/` 提供，无构建链、无外部资源），是网关控制台 `/gateway` 的运营侧对应物。页面外壳本身不携带数据、不鉴权；操作人输入控制器 RBAC Bearer token，仅存于 `sessionStorage`，每次请求经 `Authorization: Bearer` 调用 `/api/v1/billing/*` 管理接口（含阶段 C 新增的自然人账号与申诉审校接口）：

- **只读分区**：概览、邀请码列表、账户余额/流水查询、自然人账号（掩码联系方式、设备凭证与会话/申诉计数）、申诉处理、边缘归属、风控策略与身份关联、合规策略与边缘资格、费率卡与系数、每日结算报表（UTC 结算日可选）、条款与公告（版本、过渡期/生效状态与发布人）。
- **写操作**（均写入控制面审计）：签发/撤销邀请码（admin，签发支持可选 `account_id` 直接归属）、账户人工调整（admin）、吊销自然人设备凭证（admin，`billing.account.device.revoke`）、申诉结案（operator，`billing.account.appeal.resolve`）、边缘归属绑定/变更（operator）与撤销（admin）、身份关联新增（operator）与解绑（admin）、合规人工审核（admin）、条款接受（operator）与撤销（admin）、执行对账（operator，GET 但写审计日志）、发布版本化条款/积分规则/公告与提前激活（admin，`billing.announcement.publish` / `billing.announcement.activate`）。
- **只读边界**：费率卡新建/修改、档位/区域/质量系数绑定、合规策略与禁用域名修改仍走 API；风控策略由配置决定，无在线修改接口。页面不缓存业务数据，刷新即重新拉取；开启自动刷新时每 10 秒拉取一次。
- **角色**：沿用控制面 RBAC（viewer 只读 / operator 以上可执行写操作 / admin 可执行管理类写操作），前端按 403 给出中文提示，具体授权仍由服务端判定。
- **测试**：`crates/meow-controller/tests/console_ui_test.cjs`（`node --test`）校验脚本语法、分区齐全、token 只走 Bearer + `sessionStorage`、无外链/内联事件及写接口路径编码；`console::tests::console_shell_is_served_unauthenticated` 校验 `/console` 与 `/console/` 无鉴权返回 HTML。

### 贡献者门户（`/portal`）

> **历史（2026-12-24 阶段 B 解冻，现已由文末移动管理版扩展）。** 首版因与桌面 GUI 数据重叠、且 `wlt-` 令牌只存在本机 `~/.meow/edge.json` 无法跨机查账而冻结；阶段 A 账号体系落地后，门户改为**配对码接入**，并移除重复的概览指标卡与「撤销 edge 授权」入口，只保留 GUI 看不到的互补能力（积分流水明细、合规资格与原因、同 owner 多设备列表）与账号/申诉自助。统一账号体系方案见 `docs/specs/account-system-design.md`。

`meow-controller` 内置单文件静态页（`crates/meow-controller/static/portal.html`，`src/portal.rs` 打包并在 `/portal`、`/portal/` 提供），面向边缘贡献者本人；外壳不携带数据、不鉴权。用户粘贴已授权设备生成的一次性 `pair-` 配对码（或兼容遗留 `dev-` / `wlt-` 设备凭证，先自动换发配对码再配对）进入门户；`acc-` 访问令牌仅存 `sessionStorage`，经 `Authorization: Bearer` 调用用户作用域接口，`rfr-` 刷新令牌仅存 `HttpOnly; Secure; SameSite=Strict` Cookie，不接受运营 RBAC 令牌，也不展示运营数据：

- **wallet 作用域接口**（挂在无 RBAC 中间件的 `billing_join_router`，按前缀接受 `wlt-` / `dev-` / `acc-`；`wlt-` 对应邀请被撤销即 401，`dev-` 的 `revoke` 仅能撤销本设备 `edge_id`，运营 RBAC 令牌仍 401）：
  - 既有 `GET /api/v1/billing/wallet/summary`、`POST /api/v1/billing/wallet/revoke`（移动门户在「我的设备」二次确认后可撤销本人设备）；
  - 只读 `GET /api/v1/billing/wallet/edges`：只列令牌 owner 名下的边缘（`active`、协议版本、接入/撤销时间）与脱敏后的合规资格（状态、原因、网络类型、ASN、`/24` 或 `/64` 网段）；不返回 `accepted_by`、`revoked_by`、`revoke_reason`、人工覆盖等运营字段；
  - 只读 `GET /api/v1/billing/wallet/entries?limit=`（默认 50、上限 200）：按时间倒序返回 `provider:<owner>` 账户的流水视图（`seq/ts_ms/kind/amount/state/edge_id/billable_bytes/reason/mature_ts_ms`），不含 `trace_id`、`credential_hash`、`rate_id`。
- **账号作用域接口**（`/api/v1/account/*`，见阶段 A 小节）：门户使用 `pair`、`pairing-codes`、`refresh`、`logout`、`terms`、`announcements`、`connection`、`usage`、`statements`、`statements/dispute`、`notifications`、`notifications/read-all`、`notifications/preferences`、`notifications/{id}/read`、`invites`、`me`、`contacts`、`devices`、`sessions`、`appeals`、`wallet`、`transfers`、`credentials`、`claim`、`close`；`refresh` 与 `logout` 校验 `Origin` 同源，条款升级时 `me.must_accept_terms` 触发全页重确认横幅，写操作被 403 `terms_required` 拦截。
- **页面分区（10 个）**：概览（积分、用量与设备控制）、跨机配对（含自助邀请额度与一次性 `inv-` 邀请码）、积分流水、合规资格、我的设备、账号与安全（含统一钱包、消费凭证签发/轮换/吊销、登录会话列表与单点吊销）、连接配置（入口/端口、Clash 模板、一次性代理密码弹窗与按日用量）、站内通知（收件箱、订阅偏好、版本化公告）、结算对账（UTC 日贡献/消费/划转/手续费/调整与争议窗口申诉）、申诉与帮助。
- **交互**：不出现验证码/密码输入框；401 清空会话回配对页；无会话时用公开 `GET /api/v1/account/terms` 探测，404 表示计费与账号模块未启用并在登录页提示；访问令牌临近过期前主动刷新，自动刷新每 15 秒一次；tab 支持方向键导航，弹窗具焦点陷阱；签发/轮换代理密码仅在一次性弹窗展示，关闭即销毁明文。
- **测试**：`crates/meow-controller/tests/portal_ui_test.cjs`（10 项：脚本语法、十分区、无密码/OTP 输入、令牌只走 Bearer + `sessionStorage`、配对/刷新/条款流程、P0-3/P1 新分区与接口、无外链/内联事件、键盘无障碍）；`portal::tests::portal_shell_is_served_unauthenticated`；`meow-billing` 的 `wallet_edges_and_entries_are_owner_scoped_and_redacted`、`account_api.rs` 的 `refresh_rejects_cross_origin_cookie_requests` 与 `same_origin_accepts_same_host_and_rejects_cross_origin`。

### 统一账号体系后端（阶段 A–D 已实施，含登录会话列表与单点吊销）

设计见 `docs/specs/account-system-design.md`；消费闭环（P0）设计见 `docs/specs/consumption-loop-design.md`。**普通用户不使用 OTP、邮箱验证码、密码或注册流程**：`POST /api/v1/billing/join` 自动建立/关联自然人账号并下发 `dev-` 设备凭证；已授权设备签发一次性 `pair-` 配对码，新设备/浏览器用配对码换取 `acc-` 访问令牌 + `HttpOnly` 刷新 Cookie。联系方式仅作可选通知/申诉线索，不作为登录因子。

- 持久化：`billing.accounts_file`（默认 `wal_dir/accounts.json`，0700/0600 原子重写 + fsync，损坏或版本不符启动 fail-closed）。令牌与配对码仅存 SHA-256 摘要，联系方式仅存带 `billing.account.hmac_secret` 的 HMAC-SHA256 摘要 + 掩码。
- 凭证分派：`wallet/summary|edges|entries|revoke` 按前缀接受 `wlt-`（遗留）、`dev-`（仅可撤销本设备 `edge_id`）、`acc-`（可撤销本人 owner 名下任意 edge）；运营 RBAC 令牌仍 401。
- 公开账号接口：`GET /api/v1/account/terms`、`POST /api/v1/account/pair`、`POST /api/v1/account/pairing-codes`（持 `dev-`/`wlt-`/`acc-`）、`POST /api/v1/account/refresh`、`POST /api/v1/account/logout`。配对码 10 min 有效、一次性、单账号最多 5 个活跃，只返回一次明文。
- 账号接口（持 `acc-`）：`GET /api/v1/account/me`、`POST /api/v1/account/claim`、`POST /api/v1/account/terms/accept`、`GET/POST /api/v1/account/contacts`、`DELETE /api/v1/account/contacts/{contact_id}`、`GET /api/v1/account/devices`、`DELETE /api/v1/account/devices/{device_id}`、`GET /api/v1/account/sessions`、`DELETE /api/v1/account/sessions/{session_id}`、`GET /api/v1/account/wallet`、`POST /api/v1/account/transfers`、`GET/POST /api/v1/account/credentials`、`POST /api/v1/account/credentials/{credential_hash}/rotate`、`DELETE /api/v1/account/credentials/{credential_hash}`、`GET/POST /api/v1/account/appeals`、`POST /api/v1/account/close`。注销会撤销全部会话/设备/配对码/消费凭证并清除联系方式，账本与审计保留不透明记录。
- 运营审校接口（阶段 C，`billing_router` RBAC 下）：`GET /api/v1/billing/user-accounts?limit=` 与 `GET /api/v1/billing/appeals?status=`（viewer）、`DELETE /api/v1/billing/user-accounts/{account_id}/devices/{device_id}?reason=`（admin）、`POST /api/v1/billing/appeals/{ticket_id}/resolve`（operator）。只返回联系方式掩码与设备元数据，不返回 `contact_hash` 或任何令牌摘要；`POST /api/v1/billing/invites` 支持可选 `account_id` 直接归属已存在账号。
- 运维注意：生产部署应配置 `billing.account.hmac_secret`，更换该密钥会使既有联系方式与代理密码摘要失效；无需配置 SMTP/短信或 OTP webhook。审计动作 `billing.account.pairing_code.issue`、`billing.account.pair`、`billing.account.claim`、`billing.account.device.revoke`、`billing.account.credential.issue`、`billing.account.credential.rotate`、`billing.account.credential.revoke`、`billing.account.transfer`、`billing.account.appeal.create`、`billing.account.appeal.resolve`、`billing.account.close` 均不含明文凭证或联系方式。

### P0-1 + P0-2 + P0-3 与 P1 消费闭环后端（已实施）

设计见 `docs/specs/consumption-loop-design.md`，开发同步说明见 `docs/specs/consumption-config-change-note.md`。P0-3 与 P1 已落地并在 `/portal`、`/console` 接入。

- **P0-2 账本划转**：`Ledger::transfer` 在单个 WAL 帧写 `provider:<owner> -amount`、`consumer:<cred> +(amount - fee)`（有手续费时另写 `platform +fee`），满足 `sum(amount) == 0` 与 `debit = credit + fee`；按 `xfer:<idempotency_key>` 幂等，WAL 回放重建回执索引；仅动用 `available = balance - hold - pending`，不计入 `total_earned` / `today_contributed`。
- `POST /api/v1/account/transfers`（持 `acc-` 且已同意当前条款）：仅允许划转到本 `account_id` 且已 `risk.link` 到同一 `subject_id` 的未禁用消费凭证；不可撤回，误操作走申诉 + admin `Ledger::adjust` 冲正。错误码：`invalid_credential_hash` / `invalid_idempotency_key`（400）、`terms_required`（403）、`credential_not_found`（404）、`insufficient_points` / `credential_subject_conflict`（409）、`transfer_limit_exceeded`（429）、`consumption_disabled`（503）。成功写 `billing.account.transfer` 审计；`GET /api/v1/account/wallet` 合并流水包含划转双向分录与 `counterparty`。
- **P0-1 凭证与网关鉴权**：`POST /api/v1/account/credentials` 对 `self_issued` 一次性返回 `proxy_user = cred_<36hex>` 与 `proxy_pass = ps_<32hex>`；账号库存带 `hmac_secret` 的 `proxy_pass_digest` 与域分离 `inbound_digest`，审计与日志不含明文。`POST .../rotate` 立即作废旧密码并返回新密码一次；`DELETE /api/v1/account/credentials/{credential_hash}` 与账号注销立即吊销全部凭证。
- 授权同步：`GET /api/v1/billing/ingest/consumer-credentials`（ingest token）下发文号与入站摘要，不下发明文或 HMAC 密钥。控制器 `ControllerAccountStore` 持久化成功后推送进程内快照；远端网关按 `MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS`（默认 5000，下限 1000）轮询，`MEOW_BILLING_AUTH_FAIL_CLOSED`（未设置则继承 `MEOW_BILLING_FAIL_CLOSED`）控制同步失败降级。`POST /api/v1/billing/ingest/reserve` 对 `self_issued` 凭证始终做活跃凭证二次校验（409 `credential_revoked`，`bound` 与静态用户保持兼容）；入站鉴权复用 `AuthHardening` 的来源白名单与失败限流，网关使用权威 `credential_hash` 而非对用户名本地二次哈希。
- **P0-3 连接配置与用量**：`GET /api/v1/account/connection` 返回部署注入的 `endpoint`/`port`、`configured`、`consumption_enabled`、`clash_template`（`<proxy_pass>` 占位符）、`credentials` 列表与 `notice`，绝不明文返回密码；`GET /api/v1/account/usage?days=`（默认 7、上限 90）按 UTC 日聚合 `Capture` 消费积分、`billable_bytes` 与 `sessions`。
- **P1 站内通知与运营触达**：`accounts.json` 新增 `notifications`、`notification_prefs`、`announcements`、`self_invite_issuances`（全部 `#[serde(default)]`）。申诉结案、凭证轮换/吊销、条款升级、资格变化、积分解冻与公告发布向活跃账号投递站内通知；用户可整体关闭或按类别静音，但关闭不影响 `403 terms_required` 与申诉处理，不发短信/邮件/OTP。
- **P1 用户侧对账与争议窗口**：`GET /api/v1/account/statements?days=` 按 UTC 日汇总贡献、消费、划转、手续费、人工调整与争议窗口状态；`POST /api/v1/account/statements/dispute` 在 `billing.experience.dispute_window_days`（默认 7 天，1..=90）内创建 `statement_dispute` 工单，超窗 409 `statement_dispute_window_closed`。
- **P1 条款/积分规则发布流程**：`GET/POST /api/v1/billing/announcements`（viewer 读 / admin 发布）支持 `terms`、`points_rules`、`announcement` 三类版本与 `notice_period_ms` 过渡期（上限 30 天），仅 `terms` 可设 `requires_reaccept`；`POST /api/v1/billing/announcements/{version}/activate` 供 admin 提前激活。生效判定为 `effective_ts_ms <= now`，过渡期内旧条款仍有效，提前激活与生效均推送站内通知。
- **P1 自助邀请 / 社交分享**：`GET/POST /api/v1/account/invites` 按 `billing.experience.{self_invite_daily_limit=3,self_invite_total_limit=20,self_invite_min_account_age_ms=86400000,self_invite_gateway_id}` 限额签发一次性 `inv-` 邀请码；当前不返积分、不设多级分销，未配置 `self_invite_gateway_id` 时返回 `invite_bootstrap_unavailable`。自助邀请为受邀人生成独立随机 `owner-self-*` / `subj-self-*` 自然人身份，`Invite.account_id` 仅存邀请人账号用于归因；入网时 `AccountState.invite_attributions` 记录「邀请人 → 受邀人 + 邀请码哈希」（不含明文，单级、可撤销），为下一阶段邀请积分奖励预留。设备派生 `acc-` 会话经 `invites:read` / `invites:write` 最小作用域授权后可调用（`POST` 仍受 `terms_required` 约束）。桌面 GUI「贡献明细 → 邀请好友」已接通额度展示、一键生成、复制邀请口令、复制邀请链接 `https://www.ai4opc.com.cn/join/<code>` 与本地离线二维码海报（`poster.rs` + `qrcode`，保存到 `~/Pictures/MewEdge-invite.png`，不上传第三方）。官网 `/join/<inv-*>` 由 nginx `sub_filter` 注入动态 `og:url` / `og:description`，`og:image` 自托管且不含邀请码；微信内置浏览器提示「在浏览器打开」。条款允许社交渠道分享，但禁止批量发放、公开挂网自取、转售或商业推广。
- 控制器配置：`billing.account.max_consumer_credentials`（默认 10）、`billing.consumption.{enabled,max_per_tx,max_per_day,fee_bps,portal_endpoint,portal_port}`、`billing.experience.*`；启动校验 `max_per_tx > 0`、`max_per_day >= max_per_tx`、`0 <= fee_bps < 10000`、`max_consumer_credentials > 0`、争议窗口 `1..=90`、自助邀请每日 `1..=100` 且累计 `>=` 每日、`<= 1000`。`consumption.enabled: false` 停止新划转、清空并停止推送消费授权快照，不影响贡献侧、账号查询与凭证吊销。

### 移动管理门户与设备暂停（新版联调）

配对会话通过 `/portal` 概览查看设备和积分。更新顺序为控制器 → 网关 → 桌面服务与 GUI。带设备凭证的新版边缘服务需要 `/api/v1/account/edge-heartbeat`，控制面不可达时将暂停贡献。远程暂停命令成功写入后需等待设备心跳确认，紧急停流使用本机暂停。撤销授权会使关联的设备凭证、派生会话和该设备尚未兑换的配对码失效，已独立配对的浏览器仍需单独退出。

详见[设备扩展设计](../specs/edge-device-expansion.md)、[分批实施与回滚](../specs/edge-device-expansion-plan.md)和[独立算力试点分析](../specs/edge-compute-outlook.md)。算力功能未开启。

### 阶段 2 GUI 与本地控制（fenestra）

- 启动 `meow-edge-gui`（纯 Rust fenestra 原生窗口，无 WebView，默认 860×700、最小 680×480），首次打开输入或点「粘贴」填入邀请码/完整邀请链接（服务平台地址默认预置为 `https://cp.ai4opc.com.cn`，完整链接会自动回填覆盖；需要时点「修改」展开地址输入框，地址无效时展开并就近说明；输入框有内容时出现内嵌清空图标，格式错误会描红对应输入框并就近说明）→ 阅读说明与实时条款版本 → 点一次「同意并开启」；入网写出 `~/.meow/edge.json` 后自动安装/刷新当前用户级后台服务（macOS LaunchAgent `io.github.meow-rs.edge` / Linux `systemd --user` 的 `meow-edge.service` / Windows `meow-edge` 登录计划任务，均无需管理员权限），服务未就绪或未运行时主界面给出状态并用「启动服务」重试；已有 `~/.meow/edge.json` 时直接进入主窗口（「运行概览」标题 + 运行状态/贡献开关卡片 + 39px 等宽数字的「可用积分 / 明日可用（冻结中）/ 今日贡献」主指标卡）并注明「可用 + 冻结中 = 账户余额；累计获得」，附「查看明细」（明细含积分与流量口径、协议/条款版本、平台补充条款与条款网页链接）；「退出并撤销授权」需在确认弹窗二次确认，成功后停止并卸载后台服务、清除本机配置。深浅色切换与窗口偏好持久化到 `~/.meow/gui-prefs.json`（0600），主界面/明细页顶栏显示「更新于 x 秒前」（首次刷新完成前为「正在更新…」，不再提供手动刷新按钮），主指标卡以强调色微染底区分主次，卡片为发丝边框配双层微阴影（主卡另带极轻强调色光晕、深色卡片顶部细高光），主/危险/描边按钮带 1px 接触微阴影；操作按钮与品牌/主题/页脚等统一使用 16px 线性图标，顶栏品牌锁定为强调色渐变标 + 「MewEdge | 闲置网络贡献」分隔排版，原生窗口/任务栏图标由 `brand::app_icon` 程序化生成；隐私提示固定页脚，错误/成功提示就近内联并具 live 语义。首次拉取钱包与状态返回前，主界面指标卡/说明行、明细页数值与同意页条款版本均以骨架占位（保持与真实内容相同的行高，避免数据到达时跳动；加载状态通过 live 标签「正在读取积分… / 正在获取当前条款版本…」播报）；页面切换以 200ms 淡入 + 4px 上移入场，同一页面内刷新不重放，系统开启「减弱动态效果」时立即到位。零积分或未开始贡献时卡片提示说明缺少什么（「还没有可用积分 / 暂无冻结积分 / 今天还没有贡献」），说明行改为「还没有积分入账…」引导；钱包读取失败时卡片提示「暂时读取不到」且错误横幅带「重试读取积分」，后台服务未运行/已停止/启动失败以「图标块 + 标题 + 说明 + 启动服务」状态面板呈现，同意页条款获取失败可就地「重新获取」，明细页服务未运行时页首同样给出状态面板与「启动服务」、出口与转发量显示「未运行」；入网页输入框下常驻说明两种邀请形式，运行状态行在暂停/连接中时就地说明如何继续。系统托盘（macOS/Windows）常驻菜单同步服务状态并提供「打开主界面 / 隐藏到托盘（驱动 `App::main_visible`）/ 暂停贡献·继续贡献 / 退出控制台」，左键单击恢复窗口、右键菜单，退出控制台不影响后台服务；顶栏与页脚为磨砂玻璃窗框（`Material::popover()` + 18px backdrop blur），内容从两栏下方滚动；「粘贴」通过 arboard 读取系统剪贴板，不再依赖 `pbpaste`/PowerShell/`xclip` 等外部工具。键盘可全程操作：启动即聚焦邀请码输入框（直接键入、Enter 进入同意页，清空或返回入网页后焦点回到输入框），顶栏位于页面控件之后进入 Tab 顺序，同意/主界面/明细页初始焦点在页面标题，切屏后滚动位置归零；退出确认弹窗为 `Overlay::modal()` 焦点陷阱（Tab 顺序「再想想」→「确认退出并撤销授权」→本地化「关闭」图标按钮，Esc 关闭），取消/Esc/完成撤销后焦点交还「退出并撤销授权」触发按钮。
- 本地控制不监听端口：`~/.meow/edge-status.json`（0600）由 edge 每秒刷新，`~/.meow/edge-command.json`（0600）承载 `pause`/`resume`/`stop`；可用 `meow iroh-edge-control status|pause|resume|stop` 检查或操作；关闭 GUI 窗口不影响后台服务。
- join 响应中的 `wallet_token`（`wlt-...`，仅存 SHA-256，重连轮换）与阶段 A 新增的 `device_token`（`dev-...`）、`account_id` 写入 `~/.meow/edge.json`；`LocalConfig::auth_token()` 优先使用 `dev-`，为空时回退旧 `wlt-`（旧 `edge.json` 无回归）。令牌仅供 GUI 调用 `GET /api/v1/billing/wallet/summary`（只读本人 provider 账户汇总）、`POST /api/v1/billing/wallet/revoke`（自助撤销本人 edge 授权，不能操作他人 edge）与 `POST /api/v1/account/pairing-codes`；同一令牌也可用于贡献者门户的 `GET /api/v1/billing/wallet/edges` 与 `wallet/entries`。「贡献明细」页「生成配对码」展示并复制一次性 `pair-` 码（10 分钟有效、仅用一次），用户粘贴到门户即可跨机查看积分流水与申诉，全程无验证码/密码输入；离开明细页或点「清除」后明文不再显示。撤销邀请码会立即使其 `wallet_token` 失效。
