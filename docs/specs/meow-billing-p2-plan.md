# Spec: meow-billing P2 风控、定价与跨进程记账

Status: Active (2026-12-22)
Scope: 在 P1 站内积分闭环（`meow-billing-p1.md`）之上补齐多 gateway 记账、权威归属与授权、反作弊与质量定价。
非目标：P3 现金结算 / 提现 / 积分交易（需法务、税务、支付合规评估）；物理环境部署执行项仍在 `launch-readiness-checklist.md` 单独跟踪。积分始终仅站内闭环。

## 1. 目标与约束

P1 已交付：单进程 WAL 双分录账本、`BillingSink` 注入、`trace_id` 幂等、拨号前预扣、对账与 RBAC/Prometheus。
P2 要解决的是「把单机可信账本升级为可多实例运营的站内积分体系」，全程保持 P1 不变量 I1–I7：

- I1 gateway 侧 `TrafficFlow` 仍是唯一计费事实源；edge 自报永不发分。
- I2 `trace_id` 幂等；跨进程投递只允许 at-least-once，由账本去重。
- I3 整数积分守恒；I4 append-only；I5 低于阈值不计费；I6 先预扣后放行；I7 最小化与闭环。

## 2. 默认口径（先行决策）

| 决策 | 默认 | 可配置 | 理由 |
|---|---|---|---|
| 远程预扣失败（controller 不可达/超时） | **告警放行**（P1 §7 降级，不阻塞转发） | `fail_closed=true` 时拒绝拨号 | 可用性优先；确需强授权时逐实例启用 fail-closed |
| 供给方未授权 / 授权已撤销 / 住宅 IP 不合规 | **不进入可选池（不派单）** | 不合规时供给侧不计分 | 避免平台无偿使用未授权带宽，配合 OBS-06 合规收口 |
| 同主体交易 | **不结算、只释放预扣** | 无 | 反作弊底线，P1 已有 `consumer == provider` 雏形 |

## 3. 批次与顺序

按依赖排序，每批可独立提交；上批的产出是下批的事实来源。

### P2-1 跨进程计费 ingest（多 gateway 记账）— 已完成（2026-12-22）

- 问题：`set_billing_sink` 是进程级注入，只作用于链接 `meow-iroh` 的进程；分离部署的多个 gateway 无法共用 controller 的 WAL 账本。
- 方案：
  - `meow-billing::api` 新增独立 ingest 路由：`POST /api/v1/billing/ingest/{reserve,finalize,release}`，用独立 `BillingIngestAuth`（专用 Bearer token，与 SEC-03 RBAC 分开；未配置 token 不挂载，fail-closed）。
  - controller `billing.ingest_token`（`SecretRef` env/file）启用 ingest，并在 `BillingRuntime` 合并路由。
  - `meow-iroh` 新增 `RemoteBillingSink`：独立 OS 线程持有 `reqwest::blocking` 客户端（避开 tokio 上下文限制），同步 `reserve` 返回授权结果；`finalize`/`release` 在 2xx 或幂等重复时直接成功，网络/5xx 时追加到本地 spool 日志（0600，单条 append + fsync）后成功返回，后台按间隔重放，直到 controller 恢复；spool 上限溢出返回 `Unavailable` 触发告警与降级。
  - `BillingSink` 增加默认 `fail_closed() -> bool`；`pool.rs` 在预扣返回非拒绝类错误且 `fail_closed` 时拒绝拨号，否则保持 P1 降级。
  - gateway 进程（`meow` 内核）启动时按 `MEOW_BILLING_*` 环境变量自动装配 `ChannelBillingSink(RemoteBillingSink)`。
- 验收：
  - 两个 gateway 对同一 `trace_id` 重复上报只结算一次；reserve/finalize/release 经 HTTP 往返后账本余额与直连账本一致。
  - controller 停机时 finalize/release 进入 spool，恢复后自动补投，重建账本余额一致；重复投递幂等。
  - 预扣余额不足/Suspended 返回 409 并拒绝拨号；网络失败默认降级放行并告警，`fail_closed` 时拒绝。
  - 无/错 ingest token 返回 401；未配置 `ingest_token` 时路由不存在。
- 落地记录：
  - ingest token 由 controller 独立 `AuthStore` 承载（常量时间校验），与 SEC-03 RBAC token 完全不相交；`billing.ingest_token` 仅接受 `SecretRef`，为空在校验阶段拒绝。
  - `RemoteBillingSink` 的 HTTP 客户端构建/释放在独立 OS 线程内完成，规避 `reqwest::blocking` 在 Tokio 上下文中的运行时限制；spool 为单个追加日志（JSON Lines，目录 0700、文件 0600），旧版 JSON 数组文件启动时自动迁移，尾部半写记录截断回最后完整记录，损坏时移为 `.corrupt` 后重新开始。
  - 对账/告警：进入离线时发一次 `BillingUnavailable` 告警；重放成功追加批量 ack 记录（一次 write + fsync），积压清空或死记录达到阈值时压缩日志（清空时为空文件）。
  - 测试：`meow-billing` ingest API 单测；`meow-iroh` 5 项配置/spool 单测 + 4 项真实 HTTP 集成测试（结算与错误码、断线 spool 与重启重放、永久错误/上限、fail_closed 透传）+ 真实 relay e2e fail-closed 拒绝；`meow-controller` e2e 验证专用 token、WAL 结算与真实 BoringSSL HTTPS + CA 校验下的远程 sink。

### P2-2 权威 owner 归属与授权协议 — 已完成（2026-12-22）

- 依赖：CP-01 registry、P2-1。
- 内容：`edge_owners` 从静态配置迁到 `InstanceRegistry`，支持 owner 变更留史并按事件发生时归属结算；OBS-06 owner consent 升级为版本化协议（`agreement_version`、接受时间、撤销、操作者审计）；未授权/撤销 edge 按 §2 默认口径不派单；owner 绑定/撤销提供 operator/admin API，全量脱敏审计。
- 验收：未授权 edge 不可被选中；授权撤销后立即可见并停止派单；历史已结算事件不受归属变更影响；变更可追溯到 actor 与时间。
- 落地记录：
  - 归属事实源：`meow-control-plane::ownership::EdgeOwnershipStore` 挂在 `InstanceRegistry` 上；记录当前 owner、`agreement_version`（当前支持 `residential-edge-v1`）、接受时间/操作者、撤销时间/操作者/原因，以及 append-only `bind/change/revoke` 历史（含 `previous_owner_id`）。持久化为 `billing.wal_dir/ownership.json`（可用 `billing.ownership_file` 覆盖；目录 0700、文件 0600、原子重写 + fsync）；损坏或不支持的快照版本启动 fail-closed。
  - 静态配置迁移：`billing.edge_owners` 仅作为一次性 bootstrap seed（actor `config:billing.edge_owners`）；持久化历史存在的 edge 不再被配置覆盖，撤销后的 edge 不会因旧配置重启复活。
  - 事件时归属：`Ledger` 以生效区间 `[from_ts_ms, until_ts_ms)` 保存 owner 历史，`finalize` 以 `event.start_ts_ms` 解析 provider（同主体/自交易/未授权仍只释放预扣）；owner 变更或撤销不重写已结算分录，撤销后开始的存量/新事件供给侧不计分。启动时由 controller 将持久化历史重放进账本。
  - API：`GET /api/v1/billing/edges`（viewer）、`GET /api/v1/billing/edges/{edge_id}`（viewer，含历史）、`POST /api/v1/billing/edges/{edge_id}/owner`（operator，绑定/变更，写版本化接受记录）、`POST /api/v1/billing/edges/{edge_id}/revoke`（admin，必填 reason）；全部经 RBAC 并写脱敏审计（`billing.edge.owner.bind/revoke`）。
  - 派单闸门：`meow-billing` ingest 新增 `GET /api/v1/billing/ingest/edges/authorized`（专用 ingest token）；controller 进程内直接同步 `meow_iroh::set_authorized_edges`，独立 gateway 由 `RemoteBillingSink` 工作线程按重试间隔轮询同步。`ResidentialPoolGroup::candidates` 与 sticky 绑定路径只允许授权集合内的 edge（集合为空即不派单；首轮同步前的冷启动/旧部署保持不强制，首次同步后维持 last-known，避免故障时重新放行已撤销 edge）。
  - 测试：`meow-billing` 账本事件时归属/撤销与 API RBAC+审计+ingest 授权列表；`meow-control-plane` 归属校验/历史/快照往返；`meow-iroh` pool 授权过滤单测与远程 sink 轮询撤销 e2e；`meow-controller` `e2e_ownership.rs` 覆盖静态 seed、绑定/撤销审计、事件时归属、重启后持久化与已撤销 edge 不再计分。

### P2-3 反作弊与风控护栏 — 已完成（2026-12-22）

- 依赖：P2-2 归属事实、OBS-03/04。
- 内容：同主体拦截从 `consumer == provider` 扩到身份图谱（账户/设备/凭证组/同出口 IP）；`per-edge` 日积分上限、`per-account` 日预扣上限、单隧道最大计费字节、并发隧道上限；对偶循环流量/高频自买自卖/突发大流量检测；新账户与 edge 积分信任冻结期（pending → mature，T+1 可消费），账本扩展分录状态并保持 WAL 向后兼容，冲正可从冻结余额扣回。
- 验收：构造同主体、循环、超限场景均不产生可消费积分；冻结/解冻与冲正后守恒不变；旧 WAL 可重放升级。
- 落地记录：
  - 策略与身份图谱（`meow-billing::risk`）：`RiskPolicy` 整数限额（默认每 edge 日计分上限 1,000,000、每账户日预扣上限 1,000,000、单隧道最大 16 GiB、并发隧道 64、速度窗口 60s/30 次、循环窗口 600s、突发 1 GiB、信任冻结 24h；全部可在 `billing.risk` 配置并启动校验）。`IdentityGraph` 以 `subject_id ↔ (kind,value)` 唯一映射持久化，`kind` 支持 `owner / edge / credential / credential_group / device / egress_ip`；同一标识绑定到不同 subject 返回冲突（fail-closed）；`same_subject` 同时覆盖图谱与旧 `credential_hash == owner_id`。
  - 账本分录状态与冻结期：`LedgerEntry` 增加向后兼容字段 `state: mature|pending`、`mature_ts_ms`、`source_seq`（旧 WAL 缺省即 mature），新增 `EntryKind::Mature`。新账户或新 edge（创建/首次归属时间距今 < `trust_freeze_ms`）的 provider `Credit` 记为 pending；`AccountSnapshot.pending` 计入 `balance` 但 `available = balance - hold - pending`；`Ledger::mature_pending(now)` 追加不可变 `Mature` 分录使 `pending → mature`，controller 周期 sweep 与过期预扣释放一并执行。负向 `Reversal` 可先扣可消费余额、不足部分从 pending lot 扣回并削减后续解冻金额；正向人工调整仍即时可消费。`debit = credit + fee` 与总分叉守恒不变。
  - 预扣护栏：`reserve` 在写 WAL 前检查每账户 UTC 日累计预扣上限（释放不回退日累计）与并发未结预扣数上限，超限返回 `BillingError::RiskRejected`（ingest 映射 `429 {"error":"risk_rejected"}`，gateway 直接拒绝拨号并写 `QuotaExceeded` 审计/告警，无需 `fail_closed`）；结算需追加预扣且会超日上限时仅释放预扣不计分。
  - 结算护栏：同主体、单隧道超 `max_tunnel_billable_bytes`、突发 `>= burst_bytes_threshold`、同一消费→供给实体在速度窗口内超过 `max_settlements_per_window`、以及反向实体在循环窗口内已有成功结算（对偶循环）均只追加 `Release`（reason `risk:*`）不产生任何 provider 积分，并计入 `risk_rejected`；每 edge UTC 日计分上限通过截断 `credit`、差额计入 `platform fee` 实现（超出部分无新增可消费积分且保持守恒）。风险流历史按 `Credit` 分录在 WAL 重放时重建。
  - API 与持久化：`GET /api/v1/billing/risk/identities`、`GET /api/v1/billing/risk/policy`（viewer），`POST .../identities`（operator 绑定），`POST .../identities/unlink`（admin 解绑），`billing.risk.identity.link|unlink` 全量脱敏审计（含拒绝/冲突结果）；`BillingApiState` 注入 `BillingRiskControl`，controller `ControllerRiskControl` 将图谱持久化到 `billing.wal_dir/identities.json`（`billing.identities_file` 可覆盖；0700 目录/0600 文件/原子重写 + fsync，损坏或版本不符 fail-closed；写失败回滚内存）。账户 API 增加 `pending` 字段；Prometheus 增加 `meow_billing_pending_points`、`meow_billing_risk_rejections`。
  - 数据面：`ResidentialPoolGroup::dial_tcp` 对 `BillingError::RiskRejected` 立即拒绝拨号（与 `InsufficientPoints` / `Suspended` 同路径），`RemoteBillingSink` 将 `429 risk_rejected` 映射为 `RiskRejected`；spool 仅承载 finalize/release，风险拒绝不进入无限重试。
  - 测试：`meow-billing` 新增 `tests/risk.rs`（冻结/解冻/WAL 重启、冻结余额冲正、身份图谱同主体、隧道/突发/日上限/并发上限、高频与循环、旧 WAL 升级重放）与 `tests/api.rs` 风控 API/429/pending 用例；`meow-control-plane` 无改动（图谱归 billing）；`meow-iroh` 新增远程 `risk_rejected` 映射与真实 relay 拒绝拨号用例；`meow-controller` 新增 `e2e_risk.rs` 覆盖策略端点、身份绑定/冲突/审计、同主体拦截、ingest 429、重启持久化与 pending→mature。

### P2-4 质量与地区差异化定价 — 已完成（2026-12-22）

- 依赖：P2-2 地区归属、CP-01 与 OBS 质量指标。
- 内容：费率表版本化，`rate_version` 与整数基点系数写入事件/分录，历史事件可按旧费率重算；provider 侧按地区稀缺度、时段与质量（成功率、延迟、relay ratio、掉线率）调系数；consumer 侧按等级/套餐；`billable_bytes` 可选只算下行；admin 费率 CRUD + 生效时间 + 审计。
- 验收：同一事件用旧费率重放结果一致；切换费率只影响生效后的新事件；全部计算保持整数与 `debit = credit + fee`。
- 落地记录：
  - 费率表与整数定价（`meow-billing::rates`）：`RateCard` 版本（v1 `p1-flat` 固定 10/7 点/MiB、`total` 计费字节为基线；`effective_from_ts_ms` 严格递增、版本号单调且删除后不复用），消费侧按 `consumer_points_per_mib` × tier 基点系数（`consumer_tiers` + credential→tier 分配）；供给侧按 `provider_points_per_mib` × 组合系数（`region_modifiers`、UTC 时段 `time_windows`、质量 `QualityModifiers`：成功率缺口/延迟超基线/relay 比例/掉线率逐项整数扣减并下限 `min_quality_bps`）；`combine_coeffs` 逐步整数向下取整并夹到 `1..=100_000` bps；`billable_basis = total | downlink`；`debit = apply_bps(points(rated_bytes, consumer_ppm), consumer_bps)`、`credit = min(apply_bps(points(rated_bytes, provider_ppm), provider_bps), debit)`、`fee = debit - credit`，全程整数且守恒。`RateTable::create/update/delete` 只允许改/删未生效版本，v1 与已生效版本不可变（`PricingError::Locked`），`recompute(rate_version, rated_bytes, coeffs)` 按旧卡重算历史事件。
  - 账本：`Ledger::open_with_risk_and_rates` / `with_store_and_risk_and_rates` 注入共享 `Arc<RateTable>`；`finalize` 按 `event.start_ts_ms` 选卡并报价，`LedgerEntry` 追加向后兼容的 `rate_version`（默认 1）、`rated_bytes`、`consumer_coeff_bps`（默认 10_000）、`provider_coeff_bps`（默认 10_000），旧 WAL 缺省即 v1/1.0x 重放且金额余额不变；`Settlement`、`PendingLot` 与 `Mature` 分录携带费率戳；`billable_bytes` 仍保留 gateway 总字节事实用于对账，`rated_bytes` 记录实际计价字节；随后仍按 P2-3 日计分上限截断 `credit`（差额进平台费），`debit = credit + fee` 恒成立。
  - API 与审计：`BillingPricingControl` trait + `PricingControlError`；`GET /api/v1/billing/rates`、`GET .../rates/{version}`（viewer），`POST .../rates`、`PUT .../rates/{version}`、`DELETE .../rates/{version}`（admin），`PUT .../pricing/tiers/{credential_hash}`（admin）、`PUT .../pricing/regions/{edge_id}`（admin）、`PUT .../pricing/quality/{edge_id}`（operator）；错误码 `400 invalid_pricing_request`、`404 rate_not_found`、`409 rate_card_locked|rate_conflict`、`500 pricing_storage_error`；每次成功/拒绝写 `billing.rate.create|update|delete`、`billing.pricing.tier|region|quality.set` 脱敏审计；Prometheus 新增 `meow_billing_rate_version` 并在 `meow_billing_rate_info` 暴露 `rate_id/rate_version/billable_basis`。
  - Controller：`billing.rates_file`（默认 `wal_dir/rates.json`，0700 目录 / 0600 文件 / 临时文件+fsync+rename+父目录 fsync；缺失视为新部署默认 v1，损坏或版本不符 fail-closed；写失败 `restore` 回滚），`ControllerPricingControl` 让账本与 API 共享同一 `RateTable`，启动先加载费率表再打开账本。
  - 测试：`meow-billing` `rates` 单测（默认卡复现 P1、整数系数与质量惩罚、tier/region/time/quality 报价、downlink、校验、CRUD 生效锁与快照往返）与 `tests/pricing.rs`（旧费率重算与 WAL 重启一致、仅生效后新事件用新卡、质量+地区+时段系数记录、tier+downlink 守恒、provider 溢价夹到 debit 守恒）及 `tests/api.rs` 费率 CRUD/RBAC/审计/锁定/指标；`tests/risk.rs` 旧 WAL 默认费率字段；`meow-controller` 新增 `e2e_pricing.rs` 覆盖 CRUD/RBAC/审计/生效锁、重启持久化 0600 与按新卡结算。
  - 剩余：生产 OBS 管道需以 operator token 将各 edge 的成功率/延迟/relay 比例/掉线率经 `PUT /api/v1/billing/pricing/quality/{edge}` 推送（账本不主动抓取内核指标）；tier 分配与地区标签由 admin 经对应 API 维护并留审计。

### P2-5 住宅 IP 真实性校验与合规收口 — 已完成（2026-12-22）

- 依赖：P2-2、OBS-03/06。
- 内容：edge 注册/心跳上报出口 IP 的 ASN 与类型（可插拔查询 trait，不在转发路径做外部实时查询），拒绝机房 ASN、代理/VPN 与一 IP 多 edge 重复出口；不合规标记 `ineligible` 不派单/不计供给分，提供人工复核；补齐用途条款、目标域名黑名单与可撤销授权。
- 验收：数据中心 IP 与重复出口被拒；误判可人工恢复；判定与恢复过程有脱敏审计。
- 落地记录：
  - 存储与离线分类（`meow-billing::authenticity`）：`IpClassifier` trait + `NetworkDirectory`（最长前缀匹配 CIDR 表，文件格式 `{"version":1,"entries":[{"prefix","asn","kind"}]}`，`NETWORK_TABLE_VERSION=1`，`from_json` 校验版本/前缀/ASN 0；未命中前缀归类 `Unknown`，fail-closed）；`NetworkKind::{Residential,Business,Datacenter,ProxyVpn,Unknown}`，`deny_reason()` 拒绝 `DatacenterAsn`/`ProxyVpn`/`UnclassifiedNetwork`；`IneligibilityReason::{TermsNotAccepted,DatacenterAsn,ProxyVpn,UnclassifiedNetwork,DuplicateEgress,ManualHold}`、`EligibilityStatus::{Eligible,Ineligible}`；`AuthenticityPolicy { require_verification(默认 true), terms_version(默认 residential-use-v1), blocked_domains }` 归一化（小写、去尾点、DNS label 校验、上限 4096，拒绝 scheme/path/通配符），`host_matches_blocklist` 精确或后缀对齐子域匹配。`EdgeAuthenticityStore`：`report` 解析 IP+分类并做同 IP 多 edge 重复检测（同 IP 的 edge 全部 `duplicate_egress`，任一方移走即恢复），`review` 记录仅对当前 IP 生效的人工覆盖（`eligible` 清空原因恢复、`ineligible` 置 `manual_hold`，IP 变更自动清除），`accept_terms/revoke_terms` 版本化（版本必须等于当前 policy，revoke 清覆盖并需 admin），`set_policy` 归一化并传播（`terms_version` 变化使旧接受失效并清 eligible 覆盖）；所有状态/原因变化与操作追加脱敏 `EligibilityEvent`（`report|reevaluate|review|terms_accept|terms_revoke|policy_update`，IP 仅 `/24` 或 `/64` 掩码）；`ineligible_spans` 由追加历史推导半开不可用区间（严格模式无历史 edge 为 `[0,∞)`）；`AuthenticitySnapshot` 持久化并逐项校验（版本、edge_id、规范 IP、状态与原因/人工覆盖一致性、history `seq` 递增与 `next_seq`）。
  - 账本（`ledger.rs`）：`State.edge_ineligible` + `Ledger::set_edge_ineligible_spans` / `edge_eligible_at`（controller 从持久历史重放）；`finalize` 在归属与同主体判定后增加 `event.start_ts_ms` 时点的资格检查，不可用时只追加 `Reservation|Release`，释放原因 `compliance:ineligible`（优先级低于 `risk:same_subject`、高于无原因），不产生任何 `Capture`/`Credit`/`PlatformFee`；`LedgerCounters.compliance_rejected` 与 Prometheus `meow_billing_compliance_rejections` 统计合规释放。
  - API 与审计（`api.rs`）：`BillingEdgeAuthenticity` trait + `AuthenticityControlError`（`400 invalid_compliance_request` / `404 compliance_not_found` / `500 compliance_storage_error`）。RBAC：`GET /api/v1/billing/compliance/policy`（viewer）、`PUT .../policy`（admin，归一化）、`GET .../edges` 与 `GET .../edges/{edge_id}`（viewer，返回 `{edge,terms,history}` 且三者皆无 404）、`POST .../edges/{edge_id}/terms`（operator，body `{"version"}` 必须为当前版本）、`POST .../terms/revoke`（admin，必填 reason，返回 `{"revoked": version}`）、`POST .../review`（admin，`eligible|ineligible` + reason）。ingest：`GET /api/v1/billing/ingest/edges/authorized` 过滤 `is_eligible` 并下发 `require_verification`、`terms_version`、`blocked_domains`；新增 `POST /api/v1/billing/ingest/edges/{edge_id}/egress`（专用 ingest token，body `{"egress_ip"}` → `{"edge": view}`，审计 actor `gateway-ingest`）。审计动作 `billing.compliance.{policy.set,terms.accept,terms.revoke,eligibility.review,egress.report}` 覆盖成功、403、校验失败与 404，diff 只含掩码 IP/ASN/网络类型/状态与原因，原始 IP 不外泄。错误响应、历史与审计均无原始出口 IP。
  - 数据面（`meow-iroh`）：`compliance` 进程级黑名单（`set_blocked_domains(Option<HashSet<String>>)`、`blocked_domains_enabled`、`is_target_blocked`，精确/子域匹配，大小写与尾点归一）；`RemoteBillingSink` 授权轮询解析响应 `blocked_domains` 并安装（未返回时保持现状）；`ResidentialPoolGroup::dial_tcp` 在生成 `trace_id` 后、quota/reserve 之前拦截黑名单目标：写 `DialOutcome::Blocked` 审计并返回 `MeowError::Proxy`，不冻结积分。
  - Controller：`billing.authenticity`（`require_verification` 默认 true、`terms_version`、`blocked_domains`、`network_table_file`；配置校验错误前缀 `billing.authenticity:`）与 `billing.authenticity_file`（默认 `wal_dir/authenticity.json`，0700 目录/0600 文件/临时文件+fsync+rename+父目录 fsync；缺失视为首次部署使用配置种子，损坏或版本不符 fail-closed；写失败 `restore` 回滚）。`ControllerAuthenticityControl` 每次写入持久化后调用 `sync_all`：同步进程内网关授权集与黑名单、把 `ineligible_spans` 重放至账本；`build()` 在打开账本前加载网络表与快照、seed 归属后先同步再对外服务；旧部署可设 `require_verification: false` 保持 P1 行为。
  - 测试：`meow-billing` `authenticity` 单测（最长前缀与 unknown、机房/代理/重复出口拒绝、人工恢复与被审 edge 隔离、条款版本/必需/可撤销及撤销压过人工恢复、域名归一化与子域匹配、未验证 edge 与 spans 迁移、快照校验与往返）与 `tests/authenticity.rs`（不可用区间释放不计分、恢复后结算）及 `tests/api.rs` 合规 API/ingest egress/角色/审计/掩码/指标；`meow-iroh` `compliance`/`pool` 黑名单单测与 `remote_authorization.rs` 远端黑名单同步、`pool.rs` 黑名单目标在计费前拒绝；`meow-controller` 新增 `e2e_authenticity.rs` 覆盖严格模式未验证不派单、机房/代理/重复出口拒绝、条款与策略生命周期、人工恢复/暂停、黑名单同步、脱敏审计、违规事件释放与指标、重启持久化 0600/重放 spans，以及非法配置/网络表/快照 fail-closed。
  - 剩余：网关侧目前只同步授权集与黑名单，出口 IP 需由外部心跳/运维按授权 edge 周期调用 egress ingest API 上报（controller 已提供接口与全链路验证）；离线 `networks.json` 需运维按 ASN/BGP 数据生成并随 IP 段变化更新。

### P2-6 运营化：定时对账、报表与可观测 — 已完成（2026-12-22）

- 依赖：P2-1–P2-5。
- 内容：定时 `reconcile` 将 audit 与 ledger 差异转告警；Prometheus 增加 pending/mature、风控拒绝数、ingest 失败/积压；日结报表（总分叉、平台费、top provider/consumer）；冻结/解冻周期任务；同步配置样例、runbook 与上线清单。
- 验收：差异在周期任务内可见告警；报表可由账本重算复现；指标可被抓取。
- 落地记录（详见 §10）：
  - 日结报表为纯函数 `build_daily_report(day, entries)`，只由该 UTC 日的不可变分录重算，无独立状态，WAL 重放后逐字段一致；`GET /api/v1/billing/reports/daily?day=YYYY-MM-DD` 默认上一 UTC 日，非法日期 `400 invalid_report_date`。`meow-billing::report` 另提供 `utc_day_bounds`、`utc_date`、`parse_utc_date`。
  - 控制面 `BillingRuntime::attach` 启动周期任务：`spawn_reconcile` 按 `reconcile_interval_secs`（默认 300s）对比内核 audit 与账本，差异发 `AlertKind::BillingReconcileDrift`（`kind=billing_reconcile_drift`、`/api/v1/alerts` 与 `meow_cp_alert_total` 可见）并写 `billing.reconcile` 审计，只报不自动补账；`spawn_daily_reports` 按 `report_interval_secs`（默认 3600s）对上一 UTC 日出日结，写 `billing.report.daily` 审计与 `billing daily close report` 日志。配置 `Some(0)` 启动校验拒绝。
  - 指标可抓取：控制面 `meow_billing_pending_lots`、`meow_billing_matured_points`、`meow_billing_matured_lots`、`meow_billing_ingest_requests`、`meow_billing_ingest_failures`、`meow_billing_ingest_auth_failures`（ingest 外层中间件对 `>=400` 与 401 计数）；网关侧 `meow_billing_ingest_pending`、`meow_billing_ingest_spooled_total`、`meow_billing_ingest_delivered_total`、`meow_billing_ingest_dropped_total`、`meow_billing_ingest_errors_total`。冻结/解冻仍由既有 `spawn_sweep`（`sweep_expired` + `mature_pending`）执行，P2-6 补齐计数与观测。
  - 同步产物：`deploy/controller/controller.json.example` 与 `issue-material.sh` 新增 `reconcile_interval_secs`/`report_interval_secs`；`docs/runbooks/billing.md`；`crates/meow-iroh/README.md` 指标段；本文件 §10 与 `launch-readiness-checklist.md` 进度。
  - 测试：`meow-billing` `tests/reports.rs`（日结聚合/排名/解冻/WAL 重放复现、ingest 指标计数）与 `tests/api.rs`（日报端点、日期校验、Prometheus 指标）；`meow-iroh` `observability` 指标抓取断言；`meow-controller` `tests/e2e_operations.rs`（真实内核 audit 驱动周期漂移告警与审计、日结任务与端点复现、指标随解冻/ingest 变化、零周期配置拒绝）。

## 4. P2-1 技术落点

### 4.1 账本侧 ingest（`crates/meow-billing/src/api.rs`）

- 独立 trait `BillingIngestAuth::authenticate(token) -> bool`；`BillingIngestState { ledger, auth }`；`billing_ingest_router(state)`。
- `POST /api/v1/billing/ingest/reserve`：`{trace_id, credential_hash, hold}` → `200 {"reserved": true}`；`credential_hash` 必须为 `cred_` 前缀的不可逆哈希（拒绝明文凭证）；余额不足返回 `409 {"error":"insufficient_points"}`，Suspended 返回 `409 {"error":"account_suspended"}`。
- `POST /api/v1/billing/ingest/finalize`：`BillingEvent` JSON（`deny_unknown_fields`）→ `200 {"accepted": true, "settled": bool}`；重复 `trace_id` 返回 200（幂等，`settled:false`）。
- `POST /api/v1/billing/ingest/release`：`{trace_id}` → `200 {"released": bool}`；幂等。
- 错误统一机器可读 code，便于 gateway 映射为 `BillingError`。

### 4.2 gateway 侧远程 sink（`crates/meow-iroh/src/remote_billing.rs`）

- `RemoteBillingConfig { endpoint, token, ca_cert_pem, timeout, spool_path, retry_interval, workers, max_spool, fail_closed }`，`Debug` 脱敏 token；`from_env()` 读取：
  - `MEOW_BILLING_ENDPOINT`（设置即启用）、`MEOW_BILLING_TOKEN` 或 `MEOW_BILLING_TOKEN_FILE`、`MEOW_BILLING_CA_CERT`、`MEOW_BILLING_SPOOL`（默认 `billing-spool.json`）、`MEOW_BILLING_TIMEOUT_MS`（默认 2000）、`MEOW_BILLING_RETRY_INTERVAL_SECS`（默认 5）、`MEOW_BILLING_WORKERS`（默认 4）、`MEOW_BILLING_MAX_SPOOL`（默认 20000）、`MEOW_BILLING_FAIL_CLOSED`。
- 每个计费线程自带 `reqwest::blocking::Client` 并在自身 OS 线程构建/析构（规避 tokio 上下文限制）：预留专用线程（`reserve` 通过私有优先通道同步回执，不排在结算或维护任务之后）、固定大小交付 worker 池（默认 4，`finalize`/`release` 入有界队列即返回，HTTP 投递、spool 写入与告警由池并行异步完成）、维护线程（按重试间隔重放 spool 与刷新授权集/黑名单，与在线计费互不阻塞）。
- `finalize`/`release` 传输失败或 5xx 时由交付 worker 追加到 spool 日志（JSON Lines，单条 write + fsync，同一 spool 锁串行；目录 0700、文件 0600，O(1) 与积压量无关）后继续（至少一次，不同 trace 的完成顺序不保证）；首次进入离线时发一次 `BillingUnavailable` 告警；spool 满或写盘失败丢弃该笔、计入 `spool_errors` 并告警；交付队列（8192）满在入队处返回 `Backpressure` 并告警。4xx 除 408/429 外视为永久错误，不重放，记日志丢弃。
- 周期重放 spool，成功或永久失败后追加一条批量 ack 记录并从内存队列移除；死记录达到 `COMPACT_MIN_DEAD_OPS`（256）且超过活跃记录数，或积压清空时压缩日志（原子重写仅含活跃 `Op` 记录；清空时为空文件），追加与确认的均摊 I/O 为 O(1)；重复投递依赖账本 `trace_id` 幂等。ack 追加失败时不丢失内存队列，下轮重放会幂等重试。
- `meow-app` 在 `iroh` feature 下调用 `meow_iroh::install_remote_billing_from_env()`，用 `ChannelBillingSink` 包裹后再 `set_billing_sink`；未设置 `MEOW_BILLING_ENDPOINT` 时不改变现有行为。

### 4.3 controller 装配（`crates/meow-controller`）

- `billing.ingest_token: Option<SecretRef>`；启用时解析为非空 token，构造独立 `AuthStore`（常量时间校验）与 `ControllerBillingIngestAuth`，挂载 ingest 路由；`BillingRuntime` 暴露 `ingest_router: Option<Router>` 与主路由合并。
- 示例配置与 `issue-material.sh` 增加默认关闭的 ingest token 文件引用；文档注明 ingest 仅暴露在 HTTPS 管理面。

## 5. P2-2 技术落点

### 5.1 归属与协议模型（`crates/meow-control-plane/src/ownership.rs`）

- `EdgeOwnership { edge_id, owner_id, agreement_version, accepted_ts_ms, accepted_by, revoked_ts_ms, revoked_by, revoke_reason }`；`is_active()` 定义可派单状态。
- `OwnershipEvent { seq, ts_ms, actor, edge_id, action: bind|change|revoke, owner_id, previous_owner_id, agreement_version, reason }` 为 append-only 历史；`owner_at(edge_id, ts_ms)` 按事件时间重放绑定/撤销，供测试与对账。
- 校验：`edge_id` 为 64 位小写 hex（EndpointId）；`owner_id` 1..=128 且不含空白/控制字符；`agreement_version` 必须在 `SUPPORTED_AGREEMENT_VERSIONS`（当前 `residential-edge-v1`）；`actor`/`reason` 必填且限制长度。相同 active 绑定幂等；owner 变化记 `change`；撤销幂等，未知 edge 返回 `NotFound`。
- `OwnershipSnapshot { version, edges, history }` 为持久化格式；`restore` 校验版本与字段并按 `seq` 重排历史。

### 5.2 账本事件时归属（`crates/meow-billing/src/ledger.rs`）

- `edge_history: HashMap<edge_id, Vec<EdgeOwnerSpan>>`，span 为半开区间 `[from_ts_ms, until_ts_ms)`。
- `bind_edge_at(edge, owner, ts)` 关闭当前 span 并开启新 span（同 owner 幂等，乱序时间收敛到前一段起点）；`revoke_edge_at(edge, ts)` 关闭当前 span；`link_edge` 保留为从 0 生效的旧静态兼容入口。
- `finalize` 使用 `edge_owner_at(edge_id, event.start_ts_ms)`；`start_ts_ms` 时无有效归属、同主体或非计费结果均只追加 `Release` 不产生 provider `Credit`。

### 5.3 API 与 ingest 授权列表（`crates/meow-billing/src/api.rs`）

- `BillingEdgeOwnership` trait 注入 `BillingApiState` 与 `BillingIngestState`；错误映射 `Invalid → 400`、`NotFound → 404 edge_not_found`、`Storage → 500 ownership_storage_error`。
- RBAC 路由：`GET /api/v1/billing/edges`、`GET /api/v1/billing/edges/{edge_id}`（viewer）；`POST .../owner`（operator）；`POST .../revoke`（admin）。每次成功/失败都写 `billing.edge.owner.bind|revoke` 脱敏审计，携带 actor、目标 edge、owner、版本/原因与时间。
- ingest 路由：`GET /api/v1/billing/ingest/edges/authorized` 只返回 active 记录；复用专用 ingest token 中间件，未配置 token 不挂载。

### 5.4 数据面派单闸门与 controller 装配

- `meow-iroh::authorization`：进程级受控集合（`None` 未启用，`Some(set)` 仅集合内可派单）；`ResidentialPoolGroup::candidates` 与 sticky 绑定检查统一过滤；无候选时错误注明 authorization enforced。
- `RemoteBillingSink` 工作线程启动时及每个重试周期末尾轮询授权列表，成功即替换集合；失败保留 last-known（首次同步前不强制）。
- `meow-controller::billing`：`ControllerEdgeOwnership` 桥接 registry → 持久化 → 账本 span → `meow_iroh::set_authorized_edges`；持久化失败回滚内存快照并返回 `Storage`；`billing::build` 负责加载快照、seed 静态配置、重放账本历史与首次同步。

## 6. 实施提交顺序

1. [x] `docs(billing): add P2 roadmap and implementation order` — 本文件。
2. [x] `feat(billing): add ingest API for remote gateway accounting` — ingest 路由、鉴权 trait 与单测。
3. [x] `feat(iroh): add remote billing sink with durable spool` — 远程 sink、fail-closed、内核环境变量装配与测试。
4. [x] `feat(controller): mount billing ingest with dedicated token` — 配置、路由合并与 e2e。
5. [x] `docs(billing): document P2-1 remote ingest deployment` — 示例配置、清单与 P2 进度勾选。

P2-2（2026-12-22）：

6. [x] `feat(billing): attribute provider credit by event-time edge ownership` — 账本生效区间归属与撤销测试。
7. [x] `feat(control-plane): add versioned edge ownership and agreement registry` — registry 归属/协议/历史/快照。
8. [x] `feat(billing): enforce versioned edge ownership across ledger and gateway` — 归属 API、ingest 授权列表、pool 闸门、远程轮询与 controller 持久化装配。
9. [x] `docs(billing): document P2-2 ownership and agreement deployment` — 示例配置、README、上线清单与进度勾选。

P2-3（2026-12-22）：

10. [x] `feat(billing): add risk policy, identity graph and trust-frozen credits` — 账本状态/冻结期、策略与护栏、身份图谱与单测。
11. [x] `feat(billing): expose risk policy, identity graph API and pending balances` — 风控 API/审计、429 映射、pending 指标与测试。
12. [x] `feat(iroh): reject dials and map remote errors on risk blocks` — 数据面风险拒绝与远程映射测试。
13. [x] `feat(controller): persist identity graph and run pending maturity sweep` — identities 持久化、周期解冻与 controller e2e。
14. [x] `docs(billing): document P2-3 risk guardrails deployment` — 示例配置、签发脚本、清单、README 与进度勾选。

P2-4（2026-12-22）：

15. [x] `feat(billing): add versioned rate cards and integer pricing engine` — 费率卡片、整数基点定价、分录费率戳与账本/重放测试。
16. [x] `feat(billing): expose rate card CRUD and pricing inputs API` — RBAC/审计 CRUD、tier/region/quality 输入、指标与 API 测试。
17. [x] `feat(controller): persist rate table and wire differentiated pricing` — rates 持久化、controller 装配与 e2e。
18. [x] `docs(billing): document P2-4 differentiated pricing deployment` — 示例配置、签发脚本、清单、README 与进度勾选。

P2-5（2026-12-22）：

19. [x] `feat(billing): add edge authenticity store, compliance ledger gates and audit APIs` — 离线网络分类、资格/条款/策略存储、账本合规释放与合规 API/审计。
20. [x] `feat(iroh): enforce compliance blocklist and sync authenticity feed` — 网关黑名单同步、拨号前拦截与远程/数据面测试。
21. [x] `feat(controller): persist authenticity policy and gate dispatch on edge eligibility` — authenticity 持久化、controller 装配、授权过滤与 e2e。
22. [x] `docs(billing): document P2-5 authenticity and compliance deployment` — 示例配置、签发脚本、清单、README 与进度勾选。

P2-6（2026-12-22）：

23. [x] `feat(billing): add daily close reports and operations metrics` — `report.rs` 纯函数日结与日期工具、账本 `daily_report`/`matured_*` 计数/ingest 指标、日报 API 与 Prometheus 指标、单测与 API 测试。
24. [x] `feat(iroh): expose remote ingest backlog and failure metrics` — 远程 sink 全局计数与 `meow_billing_ingest_*` 指标。
25. [x] `feat(controller): schedule periodic reconcile alerts and daily reports` — `AlertKind::BillingReconcileDrift`、`reconcile_interval_secs`/`report_interval_secs`、周期对账告警与日结任务、e2e 配置补齐与 `e2e_operations.rs`。
26. [x] `docs(billing): document P2-6 operations, runbook and metrics` — 本文件 §10、runbook、配置样例、签发脚本、README 与上线清单进度。

## 7. P2-3 技术落点

### 7.1 策略与身份图谱（`crates/meow-billing/src/risk.rs`）

- `RiskPolicy` 为 `serde(default, deny_unknown_fields)` 的整数限额结构；`validate()` 拒绝 0 上限（`trust_freeze_ms = 0` 允许用于显式关闭冻结）。
- `IdentityGraph` 以 `(kind, value)` 为唯一键、`subject_id` 为值，提供 `link / unlink / list / subject_of / same_subject / consumer_entity / provider_entity / snapshot / restore`。`IdentityLink { subject_id, kind, value, added_ts_ms, added_by }`；`IdentitySnapshot { version=1, links }` 持久化并逐项校验。
- `same_subject(credential_hash, owner_id, edge_id)` 比较消费侧 `{credential_hash, credential→subject}` 与供给侧 `{owner_id, owner→subject, edge→subject}` 的交集，覆盖旧 `consumer == provider` 与图谱同主体；`consumer_entity` / `provider_entity` 产出速度与循环检测的实体键。

### 7.2 账本（`crates/meow-billing/src/ledger.rs`、`model.rs`）

- `EntryState { Mature(default), Pending }`；`LedgerEntry` 追加 `state`、`mature_ts_ms`、`source_seq`（全部 `serde(default)`/可选，旧 WAL 字段缺省按 mature 重放）；新增 `EntryKind::Mature`（金额等于剩余 pending lot，不改 balance，仅 `pending -= amount` 并移除 lot）。
- `State` 维护 `pending_lots: BTreeMap<credit_seq, PendingLot>`、`daily_edge_credit`、`daily_account_reserve`、`settled_flows`、`risk_rejected`；`with_store_and_risk` 重放时由 `Credit` 分录重建日计分、流历史与 pending lot，由 `Reservation` 重建日预扣累计。
- `reserve` 顺序：幂等/冲突 → 金额正数 → 账户/暂停 → 日预扣上限 → 并发未结预扣上限 → 可用余额 → 写 `Reservation`。`finalize` 在归属与 billable 判断后依次评估同主体、单隧道字节、突发、速度、循环；命中则写 `Release(reason="risk:*")` 并返回 `Ok(None)`；随后按日计分上限截断 `credit`（`fee = debit - credit`）；需要 top-up 时校验可用余额与日预扣上限（超限释放不计分）；新账户/edge 的 `Credit` 写 `state=Pending, mature_ts_ms=end+freeze`。
- `apply_entry` 的 `Reversal` 负向先消耗 available，不足部分从最早 pending lot 扣减 `shortfall` 并同步 `pending`；`Mature` 释放剩余 lot。`mature_pending` 批量追加 `Mature` 分录，失败回滚 `seq`。
- `Ledger::open_with_risk(path, policy, graph)`、`Ledger::with_store_and_risk(...)` 供 controller/测试注入；`risk_policy()`、`identity_graph()`、`total_pending_points()`、`pending_lots()` 供 API/指标/测试使用。

### 7.3 API 与 controller 装配（`api.rs`、`crates/meow-controller`）

- `BillingRiskControl` trait + `RiskControlError { Invalid|Conflict|NotFound|Storage }` + `From<IdentityError>`；`BillingApiState.risk`。路由：`GET /api/v1/billing/risk/identities`、`GET /api/v1/billing/risk/policy`、`POST /api/v1/billing/risk/identities`、`POST /api/v1/billing/risk/identities/unlink`。错误码：`400` 校验消息、`409 identity_conflict`、`404 identity_not_found`、`500 risk_storage_error`。
- `ingest_error` / `ledger_status` 将 `BillingError::RiskRejected` 映射为 `429 risk_rejected`；账户响应与调整响应暴露 `pending`；Prometheus 增加 `meow_billing_pending_points` 与 `meow_billing_risk_rejections`。
- controller `BillingRuntimeConfig` 增加 `risk: RiskPolicy` 与 `identities_file`；`identities_path()` 默认 `wal_dir/identities.json`；`validate()` 校验策略。`ControllerRiskControl` 复用 ownership 的持久化模式（0700 目录、0600 文件、临时文件 + fsync + rename、父目录 fsync、写失败 restore 回滚），`build()` 先加载图谱再 `Ledger::open_with_risk`，并把同一 `Arc<IdentityGraph>` 注入账本与 API；`spawn_sweep` 同周期调用 `sweep_expired` 与 `mature_pending`。

### 7.4 数据面（`crates/meow-iroh`）

- `pool.rs` 的 reserve 拒绝分支增加 `BillingError::RiskRejected(_)`，走 `reject_billing`（`QuotaExceeded` 审计 + 告警 + 拨号错误），不依赖 `fail_closed`。
- `remote_billing.rs` 的 `reserve_remote` 将 `"risk_rejected"` 映射为 `BillingError::RiskRejected("remote")`；finalize/release 的风险释放由账本返回 200，不会被 spool 无限重放。


## 8. P2-4 技术落点

### 8.1 费率卡片与整数定价（`crates/meow-billing/src/rates.rs`）

- `RateCard { version, rate_id, effective_from_ts_ms, consumer_points_per_mib, provider_points_per_mib, billable_basis, consumer_tiers, region_modifiers, time_windows, quality, created_ts_ms, created_by }`；`NewRateCard` 为 admin 输入（不含 version/created）；`BillableBasis` 为 `total`（默认，`event.billable_bytes`）或 `downlink`（`event.bytes_in`）。
- `ProviderQuality { success_bps, latency_ms, relay_ratio_bps, disconnect_bps }`；`QualityModifiers` 默认成功率缺口权重 10_000 bps、延迟基线 200ms 每 10ms 扣 5 bps、relay 权重 5_000 bps、掉线权重 10_000 bps、下限 5_000 bps；`coefficient_bps` 逐项整数扣减后夹到 `[min_quality_bps, 10_000]`。
- `TimeWindow { start_hour, end_hour, coeff_bps }` 为 UTC 半开区间，可跨午夜（`start > end`），校验不重叠；`combine_coeffs` 将地区/时段/质量三个系数以 u128 逐步向下取整并夹到 `[1, 100_000]` bps；`apply_bps` 与 `points` 均整数向下取整。
- `RateTable`（`RwLock`）：`create/update/delete` 只允许未生效卡片（`effective_from_ts_ms > now`），版本号由 `next_version` 单调分配且删除后不复用；v1 与已生效卡片不可变（`PricingError::Locked`），`effective_from_ts_ms` 必须严格递增；`set_tier/set_region/set_quality` 管理定价输入；`quote(event)` 按 `event.start_ts_ms` 选卡；`recompute(rate_version, rated_bytes, consumer_bps, provider_bps)` 供历史重算；`PricingSnapshot { version, next_version, cards, consumer_tiers, edge_regions, quality }` 持久化并逐项校验（版本严格递增、首卡必须 v1 且 effective=0）。

### 8.2 账本与分录（`model.rs`、`ledger.rs`）

- `LedgerEntry` 追加 `rate_version`（默认 1）、`consumer_coeff_bps`/`provider_coeff_bps`（默认 10_000）、`rated_bytes: Option<u64>`（旧 WAL 缺省 `None`），保持 `rate_id` 与 `billable_bytes`（gateway 总字节事实，用于对账）；`Settlement` 暴露 `rate_id/rate_version/rated_bytes/consumer_coeff_bps/provider_coeff_bps`。
- `finalize` 在风控检查后 `rates.quote(event)` 取 `debit/raw_credit`，写入分录时 `stamp_rate` 记录费率卡版本、计价字节与两个系数；随后仍按 P2-3 每 edge 日上限截断 `credit`（差额进平台费），因此 `debit = credit + fee` 始终成立；`billable_basis = downlink` 时按 `bytes_in` 计价但 `billable_bytes` 保持总字节。
- `PendingLot` 与 `Mature` 分录沿用原 Credit 的费率戳；`Ledger::rate_table()` 暴露共享表；旧 `open_with_risk` / `with_store_and_risk` 仍可用并使用默认 `p1-flat` 表。

### 8.3 API 与 controller 装配（`api.rs`、`crates/meow-controller`）

- `BillingPricingControl` trait 方法 `snapshot/get/create/update/delete/set_tier/set_region/set_quality`；`PricingControlError { Invalid|NotFound|Locked|Conflict|Storage }` 由 `PricingError` 转换。
- 路由：`GET /api/v1/billing/rates`、`GET .../rates/{version}`（viewer）；`POST .../rates`、`PUT .../rates/{version}`、`DELETE .../rates/{version}`、`PUT .../pricing/tiers/{credential_hash}`、`PUT .../pricing/regions/{edge_id}`（admin）；`PUT .../pricing/quality/{edge_id}`（operator）。错误：`400 invalid_pricing_request`、`404 rate_not_found`、`409 rate_card_locked|rate_conflict`、`500 pricing_storage_error`。审计动作：`billing.rate.create|update|delete`、`billing.pricing.tier|region|quality.set`（含拒绝与冲突结果）。
- Prometheus：`meow_billing_rate_info{rate_id,rate_version,billable_basis,min_billable_bytes,billable_outcome}` 与 `meow_billing_rate_version` 反映当前生效卡。
- Controller：`billing.rates_file`（默认 `wal_dir/rates.json`），`ControllerPricingControl` 复用 0700/0600/原子重写+fsync 模式，写失败 `restore` 回滚并返回 `Storage`；`build()` 先加载费率表再 `Ledger::open_with_risk_and_rates`，同一 `RateTable` 注入账本与 API。

### 8.4 质量指标输入边界

- 账本只在结算时读取 `RateTable` 中已写入的质量快照，不在转发或结算路径做任何外部查询。生产由 OBS 聚合器以 operator token 定期调 `PUT /api/v1/billing/pricing/quality/{edge_id}` 推送每条 edge 的成功率/延迟/relay 比例/掉线率；未推送的 edge 质量系数为 1.0x。tier 分配与地区标签由 admin 通过对应 API 维护并在审计中留痕。

## 9. P2-5 技术落点

### 9.1 离线网络分类与资格存储（`crates/meow-billing/src/authenticity.rs`）

- `IpClassifier::classify(IpAddr) -> IpClassification { asn: Option<u32>, kind: NetworkKind }` 为唯一查询接口；`NetworkDirectory` 用最长前缀匹配的 IPv4/IPv6 CIDR 表实现，`from_json` 读取 `{"version":1,"entries":[{"prefix","asn","kind"}]}`，拒绝不支持的版本、非法前缀与 ASN 0；未命中归类 `Unknown`，缺失网络表同样是 fail-closed（全部 `unknown` → `unclassified_network`）。控制器/账本不在转发或结算热路径调用任何外部 ASN 查询。
- `NetworkKind::{residential,business,datacenter,proxy_vpn,unknown}`，`deny_reason()` 对 `datacenter → DatacenterAsn`、`proxy_vpn → ProxyVpn`、`unknown → UnclassifiedNetwork`；`IneligibilityReason` 另含 `DuplicateEgress`、`TermsNotAccepted`、`ManualHold`（均为 snake_case）。
- `AuthenticityPolicy { require_verification: bool (默认 true), terms_version: String (默认 residential-use-v1), blocked_domains: BTreeSet<String> }`；`normalize()` 小写化、去尾点、逐 label 校验 DNS 语法（拒绝 scheme/path/端口/通配符/首尾连字符），上限 4096；`validate()` 要求已归一化；`host_matches_blocklist(host, blocked)` 做精确或后缀对齐子域匹配。
- `EdgeAuthenticityStore`：
  - `report(edge, egress_ip, actor, ts)`：解析并规范化 IP、分类、更新记录（同 IP 保留人工覆盖，IP 变化清覆盖），对当前同 IP 全部 edge 以及旧 IP 残留的其它 edge 重新计算（重复检测），追加 `report`/`reevaluate` 历史事件。
  - 自动判定顺序：有效人工覆盖优先（`eligible` → 恢复且原因为空；`ineligible` → `manual_hold`）；否则依次 `terms_not_accepted`（仅 `require_verification` 且无当前版本接受记录）→ 网络类型拒绝原因 → `duplicate_egress`（同一规范 IP 计数 >1）。
  - `review(edge, decision, reason, actor, ts)`：仅作用于 edge 当前 IP 的人工覆盖，`eligible` 清空拒绝原因，`ineligible` 置 `manual_hold`；未知 edge 返回 `NotFound`。
  - `accept_terms(edge, version, actor, ts)` 要求 `version == policy.terms_version`；`revoke_terms(edge, reason, actor, ts)` 删除接受记录、清除人工覆盖并重算（撤销压过人工恢复）。
  - `set_policy(policy, actor, ts)`：归一化并替换；`terms_version` 变化时旧接受自动失效并清除状态为 `eligible` 的人工覆盖；对所有已有记录重算，对状态/原因发生变化的 edge 追加 `policy_update` 事件。
  - `ineligible_spans(edge) -> Vec<(u64, Option<u64>)>`：从追加历史按 `seq` 重放半开不可用区间；`require_verification=true` 时无历史 edge 为 `[(0, None)]`，`permissive` 且无历史为空。
  - 历史 `EligibilityEvent { seq, ts_ms, edge_id, actor, action, status, reasons, asn, network_kind, egress_ip: Option<String>, detail }`，`egress_ip` 只存掩码（IPv4 `/24`、IPv6 `/64`）；原始 IP 仅存在于内部 `EdgeEligibilityRecord`（用于重复检测与快照恢复）。
  - `AuthenticitySnapshot { version: 1, policy, records, terms, history, next_seq }` 与 `restore` 严格校验（版本、policy、edge_id、规范 IP、`Eligible` 空原因/`Ineligible` 非空原因、override 与记录 IP 一致且 actor/reason 合法、无重复 edge、terms 版本与 actor、history `seq` 严格递增且 `next_seq > max seq`）；任何失败不改变当前状态。

### 9.2 账本、API 与审计（`ledger.rs`、`api.rs`）

- 账本：`LedgerCounters.compliance_rejected`、`State.edge_ineligible: HashMap<edge_id, Vec<EdgeIneligibleSpan>>`；`Ledger::set_edge_ineligible_spans` 过滤空区间并在空集合时移除 edge，`edge_eligible_at(edge, ts)` 按 `[from, until)` 判断。`finalize` 在归属/同主体之后计算 `edge_eligible = edge_eligible_at(edge, event.start_ts_ms)`，资格不足时走 `release_for_risk`：`reason = compliance:ineligible`（优先级：`risk:same_subject` > `compliance:ineligible` > None），只追加 `Reservation|Release` 分录，不写 `Capture/Credit/PlatformFee`，不记入 `settled`；WAL 重放重建区间与计数。Prometheus 新增 `meow_billing_compliance_rejections`。
- `BillingEdgeAuthenticity` trait（`policy/record/records/terms/history/is_eligible/report/review/accept_terms/revoke_terms/set_policy`）注入 `BillingApiState` 与 `BillingIngestState`；`BillingIngestState` 同时注入 `BillingAudit` 供 gateway 动作审计；`AuthenticityControlError` 映射 `400 invalid_compliance_request`、`404 compliance_not_found`、`500 compliance_storage_error`。
- RBAC 路由：`GET /api/v1/billing/compliance/policy`（viewer）；`PUT .../policy`（admin，归一化并返回生效策略）；`GET .../edges`、`GET .../edges/{edge_id}`（viewer，后者返回 `{edge, terms, history}`）；`POST .../edges/{edge_id}/terms`（operator，body `{"version"}`）；`POST .../terms/revoke`（admin，body `{"reason"}`）；`POST .../review`（admin，body `{"decision":"eligible"|"ineligible","reason"}`，非法 decision 为 400）。所有请求（成功/403/校验失败/404）写审计动作 `billing.compliance.{policy.set,terms.accept,terms.revoke,eligibility.review,egress.report}`；review diff 含 decision/reason/status/reasons/掩码 IP/ASN/网络类型。
- ingest 路由：`GET /api/v1/billing/ingest/edges/authorized` 在 ownership active 基础上再过滤 `is_eligible`，响应增加 `blocked_domains`、`require_verification`、`terms_version`；新增 `POST /api/v1/billing/ingest/edges/{edge_id}/egress`（仅 ingest token；body `{"egress_ip"}`，审计 actor `gateway-ingest`，失败同样落审计）。响应中的 `edge` 为脱敏 `EdgeEligibilityView`（掩码 IP、ASN、网络类型、状态、原因、人工覆盖摘要，无原始 IP）。

### 9.3 数据面、controller 与部署（`meow-iroh`、`meow-controller`）

- `meow-iroh::compliance`：进程级 `blocked_domains`（`None` 关闭，`Some(set)` 启用；条目归一化）；`RemoteBillingSink` 授权轮询解析 `blocked_domains` 并安装，轮询失败保留上次集合；`ResidentialPoolGroup::dial_tcp` 在生成 `trace_id` 后、quota/reserve 前检查 `is_target_blocked(host)`，命中时写 `DialOutcome::Blocked` 审计并返回 `MeowError::Proxy`，不冻结积分。
- Controller：`billing.authenticity`（`require_verification`、`terms_version`、`blocked_domains`、`network_table_file`）与 `billing.authenticity_file`（默认 `wal_dir/authenticity.json`）；`validate()` 归一化校验配置。`ControllerAuthenticityControl` 在 0700 目录/0600 文件下原子持久化（临时文件+fsync+rename+父目录 fsync），写失败 `restore` 回滚后返回 `Storage`；每次提交与启动时 `sync_all`：同步进程内网关授权集/黑名单并把所有已记录及已绑定 edge 的 `ineligible_spans` 写入账本。`build()` 打开账本后先加载网络表与真实性快照，seed 归属后执行首次同步。`issue-material.sh` 生成默认空 `networks.json` 占位（空表 fail-closed），示例配置给出 `authenticity_file` 与 `authenticity`。
- 运维边界：`networks.json` 由 ASN/BGP 离线数据生成并由运维按 CIDR 变更更新；出口 IP 由网关心跳/外部探针携带 `egress_ip` 调 ingest egress API 上报（`RemoteBillingSink` 当前不自动上报，仅同步授权集与黑名单）；误判经 admin `review` 恢复/暂停并留脱敏历史与审计。

## 10. P2-6 技术落点

### 10.1 日结报表与运营指标（`crates/meow-billing`）

- `report.rs`（`pub mod report`）：`utc_day_bounds(day) -> (u64, u64)`（`DAY_MS = 86_400_000`，半开区间 `[start_ts_ms, end_ts_ms)`）；`utc_day(ts_ms)`、`utc_date(day) -> "YYYY-MM-DD"`（proleptic Gregorian）；`parse_utc_date("YYYY-MM-DD") -> Option<u64>` 严格校验长度、连字符、数字、年月日范围与闰年，拒绝 1970 之前与带时间后缀的输入。
- `build_daily_report(day, entries) -> DailyReport` 为纯函数：只统计 `ts_ms ∈ [start, end)` 的不可变分录，无独立状态，重启后由 WAL 重放必然复现同一结果。聚合规则：`EntryKind::Capture` 计入 `total_debits += |amount|` 与 `top_consumers`（按 `account_id` 汇总积分与事件数，`event_id` 计入 `settled_events` 去重集合）；`Credit` 计入 `total_credits += amount`，`provider:` 前缀账号计入 `top_providers`；`PlatformFee` 计入 `platform_fees`；`Mature` 计入 `matured_points`/`matured_lots`；`Reservation|Release|Reversal` 不计入报表。
- `DailyReport { day, date, start_ts_ms, end_ts_ms, settled_events, total_debits, total_credits, platform_fees, matured_points, matured_lots, balanced, top_providers, top_consumers }`（`serde(deny_unknown_fields)`）；`ReportRank { account_id, points, events }`；`top_*` 截断到 `REPORT_TOP_N = 10`，按 `points` 降序、同分 `account_id` 升序；`balanced = total_debits == total_credits + platform_fees`。
- 账本：`LedgerCounters` 增加 `matured_lots`、`matured_points`（由 `Mature` 分录在重放/追加时累加，新增后默认 0，兼容旧 WAL）；`Ledger::daily_report(day)` 持锁取分录副本后调用纯函数，`daily_report_at(ts_ms)` 按 `utc_day(ts_ms)` 取日。新增 `IngestMetrics { requests, failures, auth_failures }`、`Ledger::record_ingest_status(status: u16)`（每次调用 `requests + 1`；`>= 400` 计 `failures`；`== 401` 额外计 `auth_failures`）与 `ingest_metrics()`。
- API（`api.rs`）：`GET /api/v1/billing/reports/daily?day=YYYY-MM-DD`（viewer）返回 `DailyReport`；省略 `day` 默认上一 UTC 日（`utc_day(now_ms()).saturating_sub(1)`）；非法日期 `400 {"error":"invalid_report_date"}`。ingest 路由外层挂 `ingest_metrics_middleware`，对全部响应（含 401 与 400/409/429/500）调用 `record_ingest_status`。Prometheus 新增 gauge `meow_billing_pending_lots`、`meow_billing_matured_points`、`meow_billing_matured_lots`、`meow_billing_ingest_requests`、`meow_billing_ingest_failures`、`meow_billing_ingest_auth_failures`（原有 `meow_billing_pending_points`、`meow_billing_risk_rejections`、`meow_billing_compliance_rejections` 保持不变）。
- 模型：`ReconcileDiff::is_clean()` 判定 `missing`/`extra`/`bytes_mismatch` 均为空。

### 10.2 定时对账、日结任务与告警（`crates/meow-controller`、`crates/meow-control-plane`）

- `AlertKind::BillingReconcileDrift { missing, extra, bytes_mismatch }`，`metric_name() = "billing_reconcile_drift"`，经 `GET /api/v1/alerts` 与 `meow_cp_alert_total{kind="billing_reconcile_drift"}` 可见。
- 配置 `billing.reconcile_interval_secs`（默认 300s，`reconcile_interval()`）与 `billing.report_interval_secs`（默认 3600s，`report_interval()`），`validate()` 拒绝 `Some(0)`（`billing.reconcile_interval_secs must be positive` / `billing.report_interval_secs must be positive`）。
- `BillingRuntime` 持有 `audit_source`、`audit`、`alerts` 与两个间隔；`attach()` 在既有 `spawn_sweep`（过期预扣释放 + `mature_pending` 冻结/解冻任务）之外启动 `spawn_reconcile` 与 `spawn_daily_reports`，均用 `tokio::time::interval` + `MissedTickBehavior::Skip` 并通过 `watch` 停机。
  - `spawn_reconcile`：`spawn_blocking` 取内核 audit 快照（失败 `warn` 并跳过本轮），再对账本执行 `reconcile(&traces)`；`diff.is_clean()` 只记 debug 日志；有漂移时 `warn` 日志 + `alerts.emit(now, Severity::Warning, BillingReconcileDrift { missing, extra, bytes_mismatch })` + 审计 `actor="billing-reconciler"`、`action="billing.reconcile"`、`result="drift"`、`diff={expected, missing, extra, bytes_mismatch}`。只报警不自动补账，需 admin 经 `adjust` 冲正。
  - `spawn_daily_reports`：每次 tick 计算上一 UTC 日，内存 `last_day` 去重（进程重启后当天可能重发一次，报表由账本重算结果一致）；计算 `ledger.daily_report(day)`，输出 `tracing::info!("billing daily close report")` 并审计 `actor="billing-reporter"`、`action="billing.report.daily"`、`target=utc_date(day)`、`result="ok"`、`diff` 含报表全部汇总字段与 top 列表。
- Controller e2e 既有 6 个文件（`e2e_{authenticity,billing,ownership,pricing,risk,runtime}.rs`）仅为 `BillingConfig` 字面量补齐两个 `None` 字段；新增 `tests/e2e_operations.rs`。

### 10.3 数据面指标与运维产物（`crates/meow-iroh`、`docs`、`deploy`）

- `remote_billing.rs`：远程 sink 计数器以进程级 `OnceLock<Arc<Counters>>` 暴露，`pub fn global_stats() -> Option<RemoteBillingStats>`（`lib.rs` 重导出为 `remote_billing_stats`）；`install_from_env()` 成功装配后登记。`observability::prometheus_text()` 追加 `meow_billing_ingest_pending`（gauge，spool 待投递数）、`meow_billing_ingest_spooled_total`、`meow_billing_ingest_delivered_total`、`meow_billing_ingest_dropped_total`、`meow_billing_ingest_errors_total`（counter）；未装配远程 sink 时全部为 0。
- `docs/runbooks/billing.md`：配置表、控制面/网关指标与建议告警、周期对账与 `billing_reconcile_drift` 处置（只报不自动补账、admin `adjust`）、日结任务与报表端点字段/恒等式、冻结解冻任务、常见故障处置、数据保留与安全。
- `deploy/controller/controller.json.example` 与 `deploy/controller/issue-material.sh` 生成配置补充 `reconcile_interval_secs: 300`、`report_interval_secs: 3600`；`crates/meow-iroh/README.md` 记录 `meow_billing_ingest_*` 指标。
- 运维注意：报表按 UTC 日聚合，`?day=` 只接受 `YYYY-MM-DD`（UTC）；网关侧 `meow_billing_ingest_*` 需从各 gateway 内核 `/api/iroh/metrics/prometheus` 抓取（与控制面 `/api/v1/billing/metrics/prometheus` 分开）；对账间隔不宜短于内核 audit 快照刷新周期。
