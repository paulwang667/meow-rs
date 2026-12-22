# 数据面 P0 验收标准（单独清单）

Status: 从 `launch-readiness-checklist.md` 抽出，2026-12-21
范围：仅 P0 数据面缺口，共 13 项验收标准，按 7 个主题归组。编号与合并清单一致，便于对照。

不含：管控面项（CP-01~04、SEC-03/04、OBS-05）、合规收口（OBS-06）、可观测增强（OBS-07/08）、P1 规模化项。OBS-06~08 的实现与验收见合并清单 `launch-readiness-checklist.md` 与计划 `obs-06-08-plan.md`。

---

## A. 真机验证

- [ ] **UP-01 真实住宅 PC 真机验证**
  ≥2 台不同家庭的住宅 PC 跑 `meow iroh-edge`，gateway 配置其完整 EndpointId；curl 经 SOCKS5 的出口 IP == edge 本机 egress 探测 IP；覆盖重启后 id 稳定、断线重连、无需端口转发。当前只有模拟 edge + N0 relay 验证。
  代码侧就绪：离线模型 `tests/e2e_realnode_readiness.rs` + **真实 relay 验收** `tests/e2e_realnode_relay.rs`（真实 iroh-relay server + relay-only 地址，出口 IP==egress 探测、id 跨重启稳定、kick 后同 id 重连全部经 relay 验证）；真机运行手册 `deploy/iroh-relay/verify-realnode.sh`（已扩展覆盖 UP-01~04，打印完整 id、比对出口 IP、确认 relay 已配置）。**剩余**：在 ≥2 台家庭 PC 上实际执行该脚本。

- [ ] **UP-04 长稳与并发验证**
  N edge × M 并发连接持续运行，无连接泄漏、无串线、出口 IP 与目标一致；覆盖 circuit open/half-open 恢复期。
  代码侧就绪：`e2e_realnode_readiness.rs` 覆盖 3 edge × 8 并发无串线/无泄漏、熔断 open→half-open→closed 恢复；`e2e_realnode_relay.rs` 在真实 relay 路径上重跑 3×8 并发（两端移除 IP 传输模拟 NAT、强制走 relay），并从真实选中路径采样确认 relay 比例以 relay 为主（≥0.8）；OBS-04 relay 比例已从 iroh 真实选中路径采样（gateway `dial` 路径）。`verify-realnode.sh` 已加入并发 SOCKS5 流 + 可选小时级 soak。**剩余**：在真机上跑小时级 soak（连接泄漏需长时观察）。

## B. 自建 relay 与 wss 回退

- [ ] **UP-02 自建认证 relay（≥2 区域）**
  独立部署 `iroh-relay`，TLS/ACME，认证只允许白名单 EndpointId；关闭公网 n0 relay 后 edge 仍能注册并承载流量。
  代码侧入口已完成：`relay-urls:` / `MEOW_IROH_RELAY_URLS` / `--relay-url`；`RelayMode::Custom` 确认只拨号配置里的 relay、不含 n0 默认舰队。`tests/e2e_realnode_relay.rs` 用真实 iroh-relay server + 注入 `AccessControl` 白名单验证允许 id 连通/未授权 id 被拒。部署产物：`deploy/iroh-relay/relay.toml.example` 与 `relay-eu-west.toml.example`（LetsEncrypt TLS、`access.allowlist` 仅放行 gateway+edge id、启用 QUIC 地址发现、`min_protocol_version = iroh-relay-v3`）。**剩余**：在 ≥2 区域实际部署并做断网验证。

- [ ] **UP-03 wss 回退**
  在 UDP 443 被阻断的网络下，edge 仍能经 wss 连上 gateway 并跑通一条 SOCKS5 流量。
  `wss://` URL 已被配置入口接受；iroh 客户端将 `wss` 映射为 WebSocket-over-TLS（443），与 UP-02 同一 relay 服务。`tests/e2e_realnode_relay.rs` 覆盖 wss 配置解析 + 真实 relay 握手；`verify-realnode.sh` 在配置 wss URL 时验证 SOCKS5 流量仍通。部署产物：`deploy/iroh-relay/wss-fallback.conf.example`（edge/gateway 配置 + nftables UDP/443 阻断验证步骤）。**剩余**：真机阻断验证。

## C. 认证与身份

- [x] **SEC-01 edge token 认证与撤销**
  每 edge 独立 token，sha256 存储、constant-time 比对、HELLO 携带；revoke 后新连接被拒；token 不进日志。valid/bad/legacy 三态 e2e 已通过。

- [x] **SEC-02 客户端 credential 加固**
  argon2id hash、认证失败限速与临时封禁、源 CIDR allow-list 在 SOCKS5/HTTP 入口生效；配置测试与 `hash-password` CLI 已验证。

## D. 审计与计量

- [x] **OBS-01 数据面审计日志（请求级）**
  每请求 append-only 记录 `(credential, trace_id, edge, target, bytes, result, timestamp)`；订阅 URL / token 脱敏。
  审计 ring + `GET /api/iroh/audit` 已实现；本轮补齐进程唯一 `trace_id` 与共享流量计数（REST 视图物化实时 bytes，ring 不回填），脱敏断言覆盖凭证/session/target/error。

- [x] **OBS-02 计量与配额**
  按 credential 汇总 bytes in/out，可导出作为配额/计费依据。
  计数与 `GET /api/iroh/meters` 已实现；本轮补齐配额判定（默认告警型，`quota_enforce` 可强制拒绝）与 `GET /api/iroh/meters/export?format=csv|json` 导出。

## E. 告警与出口漂移治理

- [x] **OBS-03 出口漂移与重复出口治理**
  edge 周期性重探 egress IP；变化时记录 `duplicate_of`、失效旧 IP 的 sticky binding 并告警。
  HELLO 观察 + 漂移/重复检测已实现；本轮新增 `CTRL_EGRESS_UPDATE` 控制帧、edge 周期重探（默认 5 分钟可配）、gateway 常驻控制流分派，漂移时经 observability 失效已注册 pool 的 sticky binding。真机探测源延后，probe 可注入。

- [x] **OBS-04 告警体系**
  edge 离线、出口漂移、duplicate exit 峰值、relay 比例高、sticky 失败、auth 封禁均可触发告警。
  六类告警齐备并有 `GET /api/iroh/alerts`；本轮补齐 `HighRelayRatio`（滑动窗口 + 阈值）与 `AuthBanned`（FailureLimiter 回调 + IP 掩码）。relay 比例真实数据源已接线：gateway `dial` 路径从 iroh 当前选中路径采样链路类型（relay/direct），`record_edge_link` 保留为测试注入口。无遗留代码缺口。

## F. 路由与协议完整性

- [x] **ROUTE-01 写 / 失效 REST 端点**
  准入列表可增删（解决 config reload 不 evict 已移除 edge）、sticky 绑定可失效、可 KICK edge；四个端点已由 meow-api 测试覆盖。

- [x] **ROUTE-02 严格 sticky 模式**
  可配置绑定 edge 失败时返回 502 而非换边；`sticky-strict: true` 已由 e2e 覆盖。

## G. 文档同步

- [x] **ROUTE-03 文档同步**
  `crates/meow-iroh/README.md` 约束段已更新为「已实现」并指向本清单。

---

## 验收顺序

SEC-01/02 → UP-01/02/03 → OBS-01/02/03/04 → UP-04 → ROUTE-01/02 → ROUTE-03

前 5 项完成后即可内部灰度；全部 13 项完成是数据面发布闸门。
