# Spec: meow-billing P1 双分录积分账本

Status: Draft (2026-12-22)
Scope: 站内积分闭环（提供住宅 IP 外发流量获得积分，使用他人住宅 IP 外发流量消耗积分）。**不提现、不交易、不接现金**；不含 P2 反作弊图谱/质量定价与 P3 市场结算。

## 1. 背景与现状约束

现有数据面已经具备积分所需的最小事实集，但计量尚不可用于结算：

- `crates/meow-iroh/src/observability.rs::AuditEvent`：`ts_ms`、`trace_id`、`credential`、`session`、`target`、`edge: Option<EndpointId>`、`outcome`、`error`、`flow: Arc<TrafficFlow>`。
- `pool.rs::audit()` 在拨号时创建 `trace_id` 与共享 `flow`，隧道关闭后 `flow.totals()` 给出最终 `(bytes_out, bytes_in)`。
- `MeterCounters` 的注释明确写着 `Relaxed atomics ... diagnostics, not billing-grade accounting`：内存计数、环形审计、重启即丢、无事务/幂等——因此 P1 必须新增**计费级可靠事件与账本**，不能直接用 `/api/iroh/meters/export` 或 `/statistics` 结算。
- 可复用：`obs.check_quota()`（拨号前配额闸门）、SEC-03 RBAC + append-only 审计、OBS-03 出口漂移/重复出口治理、CP-01 instance registry（edge → owner 绑定的载体）。

## 2. 不变量（Invariants）

| ID | 不变量 |
|---|---|
| I1 | **唯一事实源是 gateway 侧 `TrafficFlow` 终结值**；edge agent 自报的 `/statistics`（`traffic_up/down`）只用于对账与异常检测，永不直接发积分。 |
| I2 | **一次隧道至多结算一次**：以 `trace_id` 为 `event_id` 做幂等键，重复投递返回 `Duplicate` 且不改账。 |
| I3 | **双分录守恒**：每笔结算 `debit = credit + platform_fee`，全程整数积分（i64），无浮点运算。 |
| I4 | **append-only**：余额是分录汇总的派生值，不做就地 `UPDATE`；纠错只能追加反向冲正分录。 |
| I5 | **只计有效流量**：仅 `outcome == Ok` 且 `billable_bytes >= MIN_BILLABLE_BYTES` 才结算；失败、握手期、0 字节一律释放预扣。 |
| I6 | **先预扣后放行**：拨号前预扣成功才允许建立隧道；绝不因账户不足放行后产生欠费。 |
| I7 | **最小化与闭环**：账本只存 `credential_hash`（`cred_<8hex>`）、`edge_id`、`trace_id`、字节与积分，不存 target/payload/明文 token；积分仅站内抵扣，不提现。 |

## 3. 架构与依赖方向

```
meow-common (trait BillingSink, TrafficFlow)
   ^                    ^
   |                    |
meow-iroh          meow-billing (Ledger / WalLedger / Pricing / Reconcile / API)
   |                    ^
   +--- 启动二进制注入 --+
```

- `BillingSink` trait 定义在 `meow-common`，签名只含基本类型：
  `fn reserve(&self, trace_id: &str, credential_hash: &str, hold: i64) -> Result<(), BillingError>`、
  `fn finalize(&self, event: BillingEvent)`、
  `fn release(&self, trace_id: &str)`。
- `meow-iroh` 通过 `observability::set_billing_sink(Arc<dyn BillingSink>)` 接收实现；**不依赖 `meow-billing`**，内核逻辑与账本解耦。
- `meow-billing` 提供 `WalLedger`（实现 `BillingSink`）与独立 axum 路由；由 `meow-controller` 挂载并复用其 `AuthStore` / `AuditLog` 做 RBAC 与管理员审计。
- `meow-api` 现有 `/api/iroh/audit`、`/api/iroh/meters/export` 保持诊断用途不变。

## 4. 数据模型

### 4.1 `BillingEvent`（gateway → 账本，不可变事实）

```rust
pub struct BillingEvent {
    pub trace_id: String,           // 唯一幂等键，与 AuditEvent.trace_id 一致
    pub start_ts_ms: u64,
    pub end_ts_ms: u64,
    pub credential_hash: String,    // cred_<8hex>(credential)，不存明文
    pub edge_id: String,            // EndpointId hex
    pub outcome: String,            // DialOutcome 序列化
    pub bytes_out: u64,             // gateway → edge（客户端上传）
    pub bytes_in: u64,              // edge → gateway（客户端下载）
    pub billable_bytes: u64,        // bytes_out + bytes_in (saturating)
}
```

### 4.2 `EntryKind` 与 `LedgerEntry`

```rust
pub enum EntryKind {
    Reservation,  // 预扣冻结（负，记入 hold 而非 balance）
    Capture,      // 预扣转实扣（负 balance，冲减 hold）
    Release,      // 释放未使用预扣（正 hold）
    Credit,       // 供给方加分（正 balance）
    PlatformFee,  // 平台抽成/风险准备金（正 balance，归 platform 账户）
    Reversal,     // 管理员冲正（正负均可，必须带 reason）
}

pub struct LedgerEntry {
    pub seq: u64,                   // 单调自增，WAL 内顺序
    pub event_id: String,           // = trace_id；冲正为 "rev:<seq>"
    pub account_id: String,
    pub kind: EntryKind,
    pub amount: i64,                // 整数积分，正=加，负=减
    pub ts_ms: u64,
    pub trace_id: String,
    pub credential_hash: String,
    pub edge_id: String,
    pub rate_id: String,            // P1 固定 "p1-flat"
    pub billable_bytes: u64,
    pub reason: Option<String>,     // 仅 Reversal 必填
}
```

### 4.3 `Account` 与 `Reservation`

```rust
pub struct Account {
    pub id: String,                 // consumer:<hash> | provider:<edge_owner> | platform
    pub owner_type: OwnerType,      // Consumer | Provider | Platform
    pub status: AccountStatus,      // Active | Suspended
    pub created_ts_ms: u64,
    // 不存 balance：balance = Σ Capture/Credit/PlatformFee/Reversal；
    // hold = Σ Reservation + Capture 的冻结部分 - Release
}

pub struct Reservation {
    pub event_id: String,
    pub account_id: String,
    pub hold_amount: i64,
    pub captured: bool,
    pub expires_ts_ms: u64,         // 超时自动 Release（P1: 5 分钟）
}
```

### 4.4 身份绑定（P1 最小集）

- `consumer:<credential_hash>`：由 credential 自动映射（credential 与账户 1:1 由注册/发行流程保证）。
- `provider:<owner_id>`：由 `edge_id → owner_id` 映射表维护（P1 可由配置文件静态提供 `edge_owners.json`，P2 接入 CP-01 registry + 授权流程）。
- **未绑定或 `consumer == provider`（自交易）**：只释放预扣，不发积分，写 `BillingReject` 审计。这是 P1 防止内测自刷的最小护栏。

## 5. 计费口径与定价（P1 固定费率）

- `billable_bytes = bytes_out.saturating_add(bytes_in)`（与 OBS-02 配额口径一致，双向总字节）；P2 可改为只算下行。
- 整数积分公式（避免浮点，统一向下取整）：
  ```
  POINTS_PER_MIB = 10
  points(bytes) = (bytes as u128 * POINTS_PER_MIB / 1_048_576) as i64
  ```
- 固定费率表 `p1-flat`：`R_CONSUMER = 10 pts/MiB`，`R_PROVIDER = 7 pts/MiB`，`platform_fee = debit - credit`（3 pts/MiB 量级，向下取整差，恒有 `debit >= credit`）。P1 不做质量系数与地区差价（系数固定 1.0）。
- `MIN_BILLABLE_BYTES = 4096`：低于该值不结算，避免握手/探测/失败连接刷账。
- **预扣预算**：`default_reserve_mib = 16`（对应 160 积分预授权）。隧道结束按实结算并释放差额；若实际流量超过预授权，则在数据面按需追加预扣（追加失败则断开连接），保证不欠费。管理员可按 credential 覆盖预授权上限。

## 6. 关键流程

### 6.1 拨号前：预扣（与 OBS-02 闸门串联）

1. `pool.rs::dial_tcp` 在拨号前生成 `trace_id`（**从 `audit()` 提前到此处**，贯穿 quota / reserve / audit / billing）。
2. 运行现有 `obs.check_quota(credential)`；若 `quota_enforce` 拒绝，记 `QuotaExceeded` 审计并返回。
3. 调用 `billing_sink.reserve(&trace_id, &credential_hash, hold)`：
   - 账户 `Suspended` 或 `balance - hold < 0` → 拒绝拨号，记 `QuotaExceeded` 审计（复用同一类别），不创建隧道。
   - 成功 → 追加 `Reservation` 分录（冻结 hold，不动 balance）。
4. 后续 `audit()` 使用同一个 `trace_id`。

### 6.2 隧道关闭：终结事件

在 `dial_tcp` 返回的 `Box<dyn ProxyConn>` 外包一层 `BillingConn`（或利用现有 `conn.with_flow` 包装器），在连接关闭 / `Drop` 时：

1. 读取 `flow.totals()` 得到 `(bytes_out, bytes_in)`，计算 `billable_bytes`。
2. 构造 `BillingEvent` 并经有界通道 `mpsc::Sender<BillingEvent>`（容量 8192）投递给账本线程；**非阻塞**，通道满时 emit `BillingBackpressure` 告警并丢弃事件（宁可少发积分，绝不阻塞数据面）。
3. 若连接在 `RESERVATION_TTL` 内从未 finalize，后台 sweep 自动 `release(trace_id)`。

### 6.3 账本线程：原子双分录

`Ledger::ingest(event)` 在**单个 WAL 帧**内原子写入一组分录（重放时整帧成功或整帧跳过）：

```
先检查 event_id 是否已结算 → 是则 Duplicate 返回
若 outcome != Ok 或 billable_bytes < MIN_BILLABLE_BYTES 或 自交易/未绑定:
    → Release(consumer, hold)  [可 + BillingReject 审计]
否则:
    debit  = points(billable_bytes, R_CONSUMER)
    credit = points(billable_bytes, R_PROVIDER)
    fee    = debit - credit
    assert!(debit >= credit)
    consumer: Capture(consumer, -debit) + Release(consumer, hold - debit)   // hold >= debit 由 6.1 保证
    provider: Credit(provider, +credit)
    platform: PlatformFee(platform, +fee)
```

若 `debit > hold`（超额追加预扣路径），先在同一帧写追加 `Reservation` 再 `Capture`，保证原子性。

### 6.4 存储：`WalLedger`（P1 默认，零新依赖）

- 帧格式：`[u32 BE len][u32 BE crc32][JSON array of LedgerEntry]`；目录 `0700`、文件 `0600`。
- 写入：批量 group commit（默认 10ms 或 64 帧触发一次 `sync_all`），兼顾崩溃安全与吞吐；`reserve` 为同步关键路径，可单帧立即 sync。
- 启动重放：逐帧校验长度与 CRC，尾部截断帧丢弃；用 `HashMap<account_id, (balance, hold)>`、`HashMap<event_id, ()>`、`HashMap<event_id, Reservation>` 重建内存索引。
- 可替换性：`LedgerStore` trait 抽象，P2/P3 可切换 `SqliteLedger` / 分布式账本而不改 `BillingSink` 契约。

## 7. 可靠性、失败语义与对账

- **幂等**：`event_id` 唯一；网络重试或 WAL 重放不会重复加分/扣分。
- **崩溃安全**：WAL 帧是原子单位；`sync_all` 前未落盘帧在重启后丢失，对应预扣由 TTL sweep 释放，不产生脏余额。
- **降级**：账本不可用 / channel 满 → 代理转发不受影响，仅暂停记账并告警；宁可少发积分，绝不引入欠费或阻塞转发。
- **对账**：`GET /api/v1/billing/reconcile` 比对 `AuditView`（成功且超阈值的 trace 集合）与已结算 `BillingEvent`，输出 `missing` / `extra` / `bytes_mismatch` 列表；**P1 只报不自动补账**，人工通过 `POST /api/v1/billing/accounts/{id}/adjust` 写反向冲正分录。

## 8. 控制面 API（复用 SEC-03 RBAC + append-only 审计）

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| GET | `/api/v1/billing/accounts/{id}` | viewer | 余额、冻结、状态、最近 20 条分录 |
| GET | `/api/v1/billing/accounts/{id}/entries?from=&to=` | viewer | 分录明细（分页） |
| GET | `/api/v1/billing/events/{trace_id}` | viewer | 单笔结算及其分录 |
| GET | `/api/v1/billing/reconcile` | operator | 审计 vs 账本差异清单 |
| POST | `/api/v1/billing/accounts/{id}/adjust` | admin | 手工冲正，必填 `reason`，写 `Reversal` + 审计 |
| GET | `/api/v1/billing/metrics/prometheus` | viewer | 累计扣分/加分/平台费、待结算事件、丢弃数、背压次数 |

所有变更经 `require(&actor, Role::...)` 并写脱敏审计；响应不含明文 credential、target 或 token。

## 9. 与现有代码的精确集成点

- `crates/meow-common/src/lib.rs`：新增 `BillingSink` trait 与 `BillingEvent` / `BillingError`（只含基础类型）。
- `crates/meow-iroh/src/pool.rs::ResidentialPoolGroup::dial_tcp`：`trace_id` 提前生成；接 `check_quota → reserve → audit`；返回连接包 `BillingConn` 在关闭时 emit 终结事件。
- `crates/meow-iroh/src/observability.rs`：新增 `set_billing_sink()` 与背压告警 `AlertKind::BillingBackpressure`（或复用现有告警通道）；`AuditEvent` / `MeterCounters` 保持不变。
- `crates/meow-billing/`（新 workspace member）：`ledger.rs`、`wal.rs`、`pricing.rs`、`reservation.rs`、`reconcile.rs`、`api.rs`、`lib.rs`。
- `crates/meow-controller/src/controller.rs`：按 `controller.json` 可选装配 `WalLedger` 并注入 `set_billing_sink`，挂载 billing 路由，复用 `AuthStore` / `AuditLog`。
- `deploy/controller/controller.json.example`：新增 `billing` 配置段（`wal_dir`、`points_per_mib`、费率、预授权上限、开关）；默认关闭，显式启用才生效。

## 10. 测试计划

单测（`meow-billing`）：
- 整数积分边界：`bytes < MIN_BILLABLE_BYTES`、除不尽、`u64::MAX` 不溢出；守恒恒等式 `debit == credit + fee`。
- 幂等：同一 `event_id` 重复 `ingest` 不改变余额与分录数。
- 预扣生命周期：`reserve → capture/release/expire`；`hold` 与 `balance` 不变量。
- WAL 恢复：正常重放、尾部截断帧、CRC 损坏帧、重放后余额一致。
- 拒绝路径：未绑定、自交易、`Suspended`、余额不足。

e2e（`meow-controller` / `meow-iroh`）：
- 复用 `tests/e2e_realnode_relay.rs` 的真实 relay 模型起一条隧道，关闭后断言 `AuditView.trace_id` 与 `BillingEvent.trace_id` 一致，且消费方扣分 == 供给方加分 + 平台费。
- 模拟重启：重建 `WalLedger` 后余额/已结算集合不变。
- 降级：billing channel 满或 sink 故障时，SOCKS5 流量仍正常转发且产生背压告警。
- RBAC：viewer 读、operator 对账、admin 冲正，其余拒绝并写审计。

## 11. 显式非目标（P1 不做）

- 现金结算 / 提现 / 积分交易 · 质量系数与地区动态定价 · 反作弊图谱与住宅 IP 真实性验证 · 多 gateway 分布式账本与全局幂等 · edge agent 自报指标发分 · 修改现有 `MeterCounters` 的诊断语义。

## 12. 实施顺序（按 Conventional Commit 分笔，均已完成）

1. [x] `feat(billing): add double-entry ledger and WAL storage` — `meow-billing` 骨架、模型、守恒与幂等单测。
2. [x] `feat(iroh): emit reliable billing events from gateway tunnels` — `BillingSink` 注入、`trace_id` 提前、连接关闭 emit、降级与 e2e。
3. [x] `feat(controller): mount billing API and reservation wiring` — 控制面装配、RBAC 路由、对账与 Prometheus 指标。
4. [x] `docs(specs): sync billing checklist and deployment config` — 配置样例与上线清单同步。

实际落点相对本文 §9 的两点细化：`meow-billing` 的 `api.rs` 用 `BillingAuth` / `BillingAudit` / `AuditSource` 三个 trait 复用控制面的 `AuthStore` / `AuditLog` 与内核审计视图，避免账本反向依赖 `meow-control-plane`；`meow-controller` 通过 `ChannelBillingSink` 注入链接进本进程的 `meow-iroh` 实例，分离部署的跨 gateway 记账属 P2 非目标。
