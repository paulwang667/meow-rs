# OBS-06~08 实施计划

Status: 2026-12-21
范围：清单 `launch-readiness-checklist.md` 第三节剩余的 OBS-06 合规收口，以及由 OBS-05 遗留扩展出的两项可观测增强（OBS-07 指标导出与时序留存、OBS-08 trace 贯通与日志最小化）。不含真机项（UP-01~04）、数据面 OBS-01~04（已完成）、管控面 CP/SEC。

## 编号说明

现有清单 OBS 只到 06：OBS-05（管控面 drift 与聚合监控）已完成，OBS-06（合规收口）是唯一未勾选项，仓库中无 OBS-07/08 定义。按用户确认的「按清单+扩展」口径：

- **OBS-06** = 清单原有项，合规收口。
- **OBS-07** = 新增，把 OBS-05 遗留的「时序留存 / 接 TSDB」落成可抓取的指标导出端点。
- **OBS-08** = 新增，把 OBS-01 的 trace_id 贯通到告警/管控面，并统一日志最小化审查。

---

## 现状与目标

| 项 | 已有 | 缺口 |
|---|---|---|
| OBS-06 合规收口 | edge key 0600 落盘、token SHA-256、argon2id、`mask_ip`、`redact_json`、append-only 审计 | 无「所有者授权 / ToS 接受」的可验证留痕；无配置加载时的明文密钥门禁；无日志最小化的统一审查断言 |
| OBS-07 指标导出 | 数据面 `GET /api/iroh/meters|audit|alerts|egress`、管控面 `GET /api/v1/metrics/fleet`；时序为内存有界缓冲 | 无 Prometheus 文本格式端点，无法被 VictoriaMetrics/Prometheus 抓取；时序留存与接 TSDB 的方式只在注释/文档里 |
| OBS-08 trace 贯通 | OBS-01 审计每条有 `trace_id`；`redact_json` 覆盖管控面审计；`mask_ip` 覆盖源 IP | 告警 `Alert` 不带 trace_id，无法从告警回查审计请求；缺少一个统一的「日志最小化」测试把 token/password/订阅 URL/credential/IP 规则一次性钉死 |

---

## OBS-06 合规收口

spec §10 的四点里，流程性内容（ISP/ToS 评估、所有者授权）以**配置门禁 + 审计留痕**落地，代码保持 fail-closed 且不引入新依赖。

1. **所有者授权留痕**：在 edge 配置增加 `owner_consent: Option<String>`（声明文本，如 `"self-owned"`），CLI `--owner-consent`；edge 启动时若 `None` 则拒绝启动并打印明确的合规提示（fail-closed）。这是"显式授权"的可验证最小实现，不采集任何个人数据。
2. **ToS 接受声明**：同上配置增加 `accepts_tos: bool`（默认 false），与 owner_consent 一起作为启动门禁。两者都写入一条本地合规审计（仅布尔/枚举，不写任何身份信息）。
3. **日志最小化**：新增 `compliance` 模块，提供 `assert_no_secret_in_log_line()` 风格的纯函数与一组固定的脱敏规则测试；把现有 `mask_ip` / `redact_json` 的规则集中文档化。
4. **密钥不写入配置 / 不进日志**：配置加载时扫描已知明文密钥字段（`token`、`password`、`secret`、`private-key` 的直接赋值），若是明文且非引用（`$ENV` / `secret:` 引用）则拒绝加载并给出脱敏错误。edge key 保持文件 0600。

落点：`crates/meow-iroh/src/edge.rs`（EdgeConfig + 启动门禁）、`crates/meow-config/src/{raw,proxy_parser}.rs`（明文密钥门禁）、新增 `crates/meow-iroh/src/compliance.rs`（规则 + 测试）、`crates/meow-app/src/main.rs`（CLI 参数）。

## OBS-07 指标导出与时序留存

1. **数据面 Prometheus 端点**：`GET /api/iroh/metrics/prometheus`，输出 `# TYPE` / `# HELP` 文本。指标源：per-credential meters（bytes_out/in/requests）、quota used/limit、alerts 计数（按 kind）、egress 变化数、relay ratio、edge count。凭证名做脱敏（用户名前缀 hash 或 `cred_N`），绝不输出 token/完整 credential。
2. **管控面 Prometheus 端点**：`GET /api/v1/metrics/prometheus`，输出 fleet totals/per-instance traffic、active_connections、alerts 计数、drift 计数、instance 状态分布。viewer 角色可读。
3. **时序留存**：明确为进程内 `VecDeque` 有界环形缓冲（数据面 alert_log/egress、管控面 FleetAggregator），在端点输出中标注保留窗口与容量；文档补充用 Prometheus/VictoriaMetrics 抓取该端点即完成长期留存，避免重复造 TSDB。

落点：`crates/meow-iroh/src/observability.rs`（`prometheus_text()` 纯函数 + snapshot）、`crates/meow-api/src/iroh.rs` + `routes.rs`（数据面端点）、`crates/meow-control-plane/src/observability.rs`（`prometheus_text()`）、`server.rs`（管控面端点）。

## OBS-08 trace 贯通与日志最小化

1. **trace_id 进告警**：`Alert` 增加 `trace_id: Option<String>`；pool 在产生 StickyFailClosed / QuotaExceeded / HighRelayRatio 等告警时带上当前 dial 的 trace_id；`GET /api/iroh/alerts` 与管控面 `alert_kind_json` 输出该字段（可选）。这样从告警可回查同一 trace 的审计记录。
2. **日志最小化审查**：新增一个端到端测试，构造含 token / password / 订阅 URL（带 userinfo）/ credential / IP 的输入，走 `redact_json` + `mask_ip` + 审计构造，断言输出中 none 含这些敏感值。把规则固化为回归测试。
3. **管控面告警带 trace**：agent 上报的指标/心跳事件若带 trace_id，透传到 `AlertLog`，使数据面与管控面告警可用同一 trace 关联。

落点：`crates/meow-iroh/src/observability.rs`（Alert 字段 + emit 辅助）、`crates/meow-iroh/src/pool.rs`（产生告警时带 trace）、`crates/meow-api/src/iroh.rs`（alert JSON）、`crates/meow-control-plane/src/{observability,server,audit}.rs`（透传 + 审查测试）。

---

## 实现顺序与提交拆分

```
OBS-06  (合规门禁：edge 配置 + 明文密钥扫描 + compliance 规则)
OBS-07  (Prometheus 端点：observability 纯函数 + 两个 API 端点)
OBS-08  (Alert.trace_id + 日志最小化审查)
docs    (勾选 OBS-06~08 + 标注新增编号与遗留)
```

理由：OBS-06 改动最独立（配置/CLI），先做；OBS-07 复用两侧 observability 快照，改动集中；OBS-08 需改 Alert 结构并跨两端，放最后降低前序返工风险。

提交（Conventional Commit，英文标题 + 英文正文）：

1. `feat(iroh): add owner-consent and plaintext-secret gates (OBS-06)`
2. `feat(observability): expose Prometheus metrics endpoints (OBS-07)`
3. `feat(iroh): propagate trace_id to alerts and enforce log minimization (OBS-08)`
4. `docs: mark OBS-06~08 complete in launch-readiness checklists`

## 验收与遗留

- 每笔 feat 配套单测；OBS-07 端点配 e2e/API 测试；OBS-08 配脱敏回归测试。
- `cargo check --workspace`、`cargo clippy --workspace --all-targets -D warnings`、`cargo fmt --check` 全绿。
- 依赖外部 `sing-box` 的 5 个 mux 测试按既有约定用 `MEOW_SMUX_E2E_ALLOW_SKIP=1` 跳过（与本次改动无关）。
- 遗留（真机/部署阶段）：ISP/ToS 的法律评估是流程工作，代码只提供声明与留痕；Prometheus 抓取与长期留存是部署配置；edge 真实 egress 探测与 relay 数据源仍随真机阶段接线。
