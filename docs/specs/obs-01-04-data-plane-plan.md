# OBS-01~04 数据面缺口实施计划

Status: 实施计划，2026-12-21
来源：`launch-readiness-data-plane.md` §D/E、`launch-readiness-checklist.md` §三。
范围：仅数据面 OBS-01~04 四个 P0 缺口。不含真机项（UP-01~04）、管控面（CP/SEC-03/04/OBS-05）、OBS-06。

指导原则（沿用已确认的节奏）：

- 本轮只落地**功能逻辑 + 离线可验证的 e2e**；依赖真实网络/真机的数据源先留**可注入的接线点**，随真机阶段统一验证。
- 不引入新运行时依赖；保持审计 ring / 告警通道的 append-only、有界、脱敏语义。
- 每项独立 Conventional Commit（英文标题 + 英文正文），验收标准勾选与文档同步单独一笔。

---

## 现状速览

| 项 | 已实现 | 缺口 |
| --- | --- | --- |
| OBS-01 请求级审计 | `AuditEvent` ring、`GET /api/iroh/audit`、e2e | `trace_id` / `bytes` 字段；端到端脱敏审查 |
| OBS-02 计量与配额 | per-credential bytes/requests、`GET /api/iroh/meters` | 配额判定；可导出格式（CSV/JSON） |
| OBS-03 出口漂移治理 | HELLO 时 egress 观察、漂移/重复检测、`GET /api/iroh/egress` | 周期性主动重探；漂移时失效旧 IP 的 sticky binding |
| OBS-04 告警体系 | edge 离线 / exit drift / duplicate exit / breaker open / sticky fail-closed 告警、`GET /api/iroh/alerts` | relay 比例高；auth 封禁（清单中「sticky 失败待补」措辞已过时，实际已实现） |

核心文件：`crates/meow-iroh/src/{observability,pool,conn,edge,gateway,wire,sticky}.rs`、`crates/meow-api/src/iroh.rs`、`crates/meow-common/src/auth_hardening.rs`、`crates/meow-app/src/main.rs`。

---

## OBS-01 请求级审计补全（trace_id + bytes + 脱敏）

**目标**：每请求 append-only 记录 `(credential, trace_id, edge, target, bytes, result, timestamp)`；订阅 URL / token 脱敏。

**方案要点**

1. `trace_id`：进程启动时记录 `boot_ms`，全局 `AtomicU64` 自增，格式 `{boot_ms:hex}-{seq:hex}`；dial 时生成并写入 `AuditEvent`。无新依赖、进程内唯一、可读，便于把同一次拨号的审计与计量关联。
2. `bytes`：审计在拨号时写入，隧道字节在关闭后才知道。`IrohStreamConn` 持有共享计数，审计事件与 conn 共用同一个 `Arc<FlowBytes>`：`poll_read/poll_write` 时同时喂给 meter 和 flow counter；`audit_snapshot()` 物化当前值。这样 ring 仍只 append，同时反映隧道累计流量（拨号失败时 bytes=0）。
3. 脱敏审查：credential 仅用户名前缀、session 为会话 id、target 仅 `host:port`（去 query/path）、error 仅错误类别；e2e 断言审计快照中不含订阅 URL、token、密码、payload。

**关键决策点**：`AuditEvent` 增加 `Arc<FlowBytes>` 字段会改动 `pool.rs::audit()` 与 `iroh.rs` 测试中的构造点，需一并调整（可控）。

**验收**：审计快照每条含唯一 trace_id 与累计 bytes；脱敏断言通过；ring 有界/有序原有测试保持绿。

**涉及文件**：`observability.rs`、`pool.rs`、`conn.rs`、`meow-api/src/iroh.rs`、`tests/e2e_observability.rs`。

---

## OBS-02 计量与配额

**目标**：按 credential 汇总 bytes in/out，可导出作为配额/计费依据。

**方案要点**

1. `QuotaConfig`：默认配额（可选）+ per-credential 覆盖，挂到 iroh pool 配置；判定点放在拨号前，用 `meter(credential)` 累计量比较。
2. 判定语义：默认 **fail-open 告警 + 审计**（超限记一条 `QuotaExceeded` 审计/告警，不硬拒绝，避免误伤）；提供 `enforce` 开关，打开后超限返回 `502` 并记 `DialOutcome::QuotaExceeded`（新变体）。配额上限缺失视为 unlimited。
3. 导出：新增 `GET /api/iroh/meters/export?format=csv|json`，字段 `credential,bytes_out,bytes_in,requests,used_quota,limit,ts_ms`；现有 `/meters` 保留为实时 JSON。

**关键决策点**：配额是「告警型」还是「强制型」默认策略——推荐默认告警、可配强制；若你希望默认强制，实现时反转 `enforce` 默认值即可。

**验收**：单测覆盖配额判定/覆盖优先级/导出格式；e2e 验证超限告警与 CSV 导出内容。

**涉及文件**：`observability.rs`、`pool.rs`、配置解析、`meow-api/src/iroh.rs`、`tests/e2e_observability.rs`。

---

## OBS-03 出口漂移与重复出口治理

**目标**：edge 周期性重探 egress IP；变化时记录 `duplicate_of`、失效旧 IP 的 sticky binding 并告警。

**方案要点**

1. Wire 新增 `EgressUpdateFrame { ip }` 控制帧（edge → gateway），复用 HELLO 的编解码风格。
2. edge 侧：`serve_once` 内 spawn 周期探测任务，用可注入的 `EgressProbe` 定期重探；IP 变化时经控制通道上报。探测周期可配（默认 5 分钟），probe 可注入以便离线用假时钟测试。
3. gateway 侧：控制通道收到 `EgressUpdate` → `observe_egress` → 若 changed，调用 `sticky.invalidate_edge(edge)`（失效该 edge 全部绑定）+ `recompute_duplicates()` + ExitDrift 告警。
4. 接线：`StickyStore` 引用注入 gateway 控制通道处理路径（当前 `observe_egress` 只在 HELLO 处理里调用，那里没有 sticky 引用）——这是本项的主要结构改动。

**关键决策点**：漂移失效以 **edge 维度**（`invalidate_edge`）而非「旧 IP 维度」实现——binding 按 edge 存储，失效该 edge 即等于失效其旧 IP 绑定。

**验收**：离线 e2e 用 `StaticEgressProbe` 序列 + `tokio::time::pause` 验证：IP 变化 → ExitDrift 告警 → 该 edge 的 sticky binding 被清空 → `duplicate_of` 更新；HELLO 首探路径保持兼容。

**涉及文件**：`wire.rs`、`edge.rs`、`gateway.rs`、`pool.rs`、`observability.rs`、`tests/e2e_observability.rs`（或新增 `e2e_egress_drift.rs`）。

---

## OBS-04 告警体系补全（relay 比例 + auth 封禁）

**目标**：relay 比例高、auth 封禁均可触发告警（其余四类已实现）。

**方案要点**

1. `HighRelayRatio`：`AlertKind` 变体已存在，缺 emit。在 `Observability` 加滑动窗口统计 `record_edge_link(edge, via_relay: bool)`，超阈值 emit。数据源优先级：① iroh 连接信息（实现时确认 API 是否暴露 direct/relay）；② 退化为 edge 在 HELLO/周期上报中自报 `relay_hint`；③ 再退化为预留注入点，真机接线。离线 e2e 通过注入 `via_relay` 序列验证告警逻辑。
2. `AuthBanned`：`FailureLimiter`（`meow-common`）加可选 `on_ban: Arc<dyn Fn(IpAddr, Duration) + Send + Sync>` 回调，封禁触发时调用；`meow-app` 装配时注入回调 → emit 数据面告警。新增 `AlertKind::AuthBanned`，`meow-api/src/iroh.rs` 的 `alert_kind_json` 补对应序列化（IP 脱敏为掩码）。

**关键决策点**：auth 封禁发生在通用 listener 层（`meow-common`），不能反向依赖 `meow-iroh`；用回调 hook + app 层装配解耦，避免下沉整个告警总线。

**验收**：单测验证回调在阈值处触发；e2e 验证两类告警进入 `alert_log` 且 `GET /api/iroh/alerts` 可见；IP 掩码脱敏断言通过。

**涉及文件**：`observability.rs`、`meow-common/src/auth_hardening.rs`、`meow-app/src/main.rs`、`meow-api/src/iroh.rs`、相关测试。

---

## 实施顺序与依赖

```
OBS-01 + OBS-02  (observability/pool/conn/API，关联紧密，可一并做)
        │
        ▼
OBS-04  (告警，复用 observability，改动小)
        │
        ▼
OBS-03  (wire/edge/gateway/sticky，涉及协议与控制通道，最复杂)
        │
        ▼
docs    (勾选清单 + 订正 OBS-04 过时措辞)
```

理由：OBS-01/02 共用可观测模块且互为验收前提；OBS-04 相对独立、改动面小；OBS-03 需改 wire 协议与控制通道，放最后降低前序返工风险。

## 提交拆分建议

按项拆分（推荐，便于独立回滚与验收）：

1. `feat(iroh): add trace_id and flow bytes to request audit` — OBS-01
2. `feat(iroh): add credential quota enforcement and meters export` — OBS-02
3. `feat(iroh): alert on high relay ratio and auth bans` — OBS-04
4. `feat(iroh): add periodic egress reprobe with sticky invalidation` — OBS-03
5. `docs: mark OBS-01~04 complete in launch-readiness checklists` — 清单勾选 + 订正措辞

如偏好更少提交，可把 1+2 合并、3+4 合并为两笔 feat + 一笔 docs。

## 待确认

- OBS-02 配额默认策略：告警型（推荐）还是强制型。
- OBS-03 探测周期默认值：5 分钟（推荐）是否合适。
- 提交拆分：按项 4 笔 feat + 1 笔 docs，还是合并为 2 + 1。

确认后即按上述顺序开始实现，每笔提交前跑 `cargo check --workspace`、clippy `-D warnings` 与 `cargo fmt --check`。
