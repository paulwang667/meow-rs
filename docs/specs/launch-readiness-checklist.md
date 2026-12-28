# 上线前置清单（Launch readiness checklist）

Status: 汇总清单，2026-12-22
来源：`residential-edge-pool.md` §9 Phase 3 的 P0 缺口 + `cluster-control-plane.md` §11 的 P2 管控面。

范围说明：

- 本清单 = **P0（数据面上线必须）+ P2（管控面上线必须）**，按依赖与主题重排为一份，而非两段拼接。
- **P1 不在本清单内**：least-inflight/weighted/fastest 调度、UDP ASSOCIATE、edge 安装包产品化、多 gateway HA、trace_id/TSDB 指标，属于上线后规模化迭代。
- 每项均已落地的能力不列入；状态统一为待办，完成一项勾选一项。

---

## 一、部署与网络就绪（数据面）

- [ ] **UP-01 真实住宅 PC 真机验证**
  验收：≥2 台不同家庭的住宅 PC 跑 `meow iroh-edge`，gateway 配置其完整 EndpointId；curl 经 SOCKS5 的出口 IP == edge 本机 egress 探测 IP；覆盖重启后 id 稳定、断线重连、无需端口转发。当前只有模拟 edge + N0 relay 验证。
  代码侧就绪：`tests/e2e_realnode_readiness.rs`（离线模型）+ `tests/e2e_realnode_relay.rs`（**真实 relay 路径**：真实 TLS/QUIC 中继 + relay-only 地址，出口 IP==egress 探测、id 跨重启稳定、kick 后同 id 重连均经 relay 验证）；真机运行手册 `deploy/iroh-relay/verify-realnode.sh`（已扩展覆盖 UP-01~04）。**剩余**：在 ≥2 台家庭 PC 上实际执行物理脚本。
- [ ] **UP-02 自建认证 relay（≥2 区域）**
  验收：独立部署 `iroh-relay`，TLS/ACME，认证只允许白名单 EndpointId；关闭公网 n0 relay 后 edge 仍能注册并承载流量（spec §4/§11）。
  进展：客户端配置入口已实现（`relay-urls:` / `MEOW_IROH_RELAY_URLS` / `--relay-url`，非空即切 `RelayMode::custom`，不含 n0 默认舰队）。部署产物：`deploy/iroh-relay/relay.toml.example` + `relay-eu-west.toml.example`（LetsEncrypt、`access.allowlist` 仅放行 gateway+edge id、QUIC 地址发现、relay v3）。`tests/e2e_realnode_relay.rs` 用真实 iroh-relay server + 注入 `AccessControl` 白名单验证：允许的 EndpointId 经 relay 连通、未授权的被 relay 拒绝。**剩余**：≥2 区域实际部署 + 断网验证。
- [ ] **UP-03 wss 回退**
  验收：在 UDP 443 被阻断的网络下，edge 仍能经 wss 连上 gateway 并跑通一条 SOCKS5 流量（spec §4/§11）。
  进展：`wss://` URL 已被配置入口接受；iroh 将 `wss` 映射为 TCP 443 上的 WebSocket-over-TLS，复用 UP-02 的 relay。部署产物：`deploy/iroh-relay/wss-fallback.conf.example`（配置 + nftables UDP/443 阻断步骤）。`tests/e2e_realnode_relay.rs` 覆盖 wss 配置解析 + 真实 relay 握手；`verify-realnode.sh` 在配置 wss URL 时验证 SOCKS5 流量仍通。**剩余**：真机 UDP/443 阻断验证。
- [ ] **UP-04 长稳与并发验证**
  验收：N edge × M 并发连接持续运行，无连接泄漏、无串线、出口 IP 与目标一致；覆盖 circuit open/half-open 恢复期。
  代码侧就绪：`e2e_realnode_readiness.rs` 覆盖 3×8 并发无串线/无泄漏、熔断 open→half-open→closed 恢复；`e2e_realnode_relay.rs` 在**真实 relay 路径**上重跑 3×8 并发（两端移除 IP 传输模拟 NAT，强制全部走 relay），并从 iroh 真实选中路径采样确认 relay 比例以 relay 为主（≥0.8）；OBS-04 relay 比例从 iroh 真实选中路径采样（此前为注入式）。`verify-realnode.sh` 已加入并发 SOCKS5 流 + 可选小时级 soak（`SOAK_SECS=3600`）。**剩余**：真机小时级 soak（长时泄漏观察）。

## 二、安全、准入与身份

- [x] **SEC-01 edge token 认证与撤销**
  验收：每 edge 独立 token，sha256 存储、constant-time 比对、HELLO 携带；revoke 后新连接被拒；token 不进日志。已由 `e2e_token_auth.rs` 覆盖 valid/bad/legacy 三态（spec §5）。
- [x] **SEC-02 客户端 credential 加固**
  验收：argon2id hash、认证失败限速与临时封禁、源 CIDR allow-list 在 SOCKS5/HTTP 入口生效（spec §6.1）；配置测试与 `hash-password` CLI 已验证。
- [x] **SEC-03 管控面 RBAC**
  验收：viewer / operator / admin 三角色；所有变更操作要求 operator+ 并写入审计（cluster §8）。
  实现：`meow-control-plane` 的 `rbac`（constant-time Bearer + 角色有序比较）+ `audit`（append-only、secret/URL 脱敏）；每变更 handler 显式校验角色并落审计，e2e 覆盖 viewer 读/operator 写/admin 专属。
- [x] **SEC-04 传输加密（配置层）**
  验收：管理 UI 与 direct-mode API 走 HTTPS；agent ↔ 控制面走 mTLS（cluster §8）。
  实现：`meow-control-plane` 的 `tls`（`HttpsConfig` / `AgentMtlsConfig` / `TransportSecurityConfig`，fail-closed 校验：启用的传输缺 cert/key/ca/server_name 一律拒绝；`SecurityStore` 版本化存储、变更全量替换；`TransportStatus` 脱敏视图，私钥路径/材料永不出现在 API 与审计；`AgentMtlsConfig::to_tls_config` 衔接 CP-04 的 `TlsConfig`）+ `server`（`GET /api/v1/security/transport` viewer 读、`PUT ...` admin 写且校验失败不改状态、写脱敏审计）。52 单测 + 5 e2e 覆盖校验/脱敏/RBAC/审计。**真实 socket 已落地**：`meow-controller`（BoringSSL，遵守 ADR-0001 单一加密库）按 `HttpsConfig` 启用 HTTPS 监听并按 `min_tls_version` 拒绝低版本；按 `AgentMtlsConfig` 启用强制客户端证书的 mTLS agent 监听；`meow-cp-agent` 用同一 CA/身份建立 mTLS 外连。`tests/e2e_runtime.rs` 验证 HTTPS RBAC API、TLS 1.2 被拒、无客户端证书被拒、有效客户端证书通过。**CA/secret 签发已落地**：`deploy/controller/issue-material.sh` 用 OpenSSL 签发 ECDSA P-256 根 CA、controller server 证书（`serverAuth` + SAN）与 agent 客户端证书（`clientAuth`），生成 0600 的 admin/viewer/kernel/agent token 文件，并产出填好绝对路径的 `controller.json` / `agent.json`（`deny_unknown_fields`、无明文 secret）；默认输出到 gitignored 的 `deploy/controller/local/`，支持 `--server-name` / `--agent-id` / `--out-dir` / `--kernel-base-url` / `--force`（保留 CA 重签 leaf 与 secret）/ `--rotate-ca`（根 CA 轮换）以在真实域名环境签发与轮换。**剩余**：在生产主机以真实 FQDN 运行签发脚本并分发 CA/证书/secret（本地 `deploy/controller/local/` 仅供本机灰度验证）。

## 三、可观测、审计、计量与合规

- [x] **OBS-01 数据面审计日志（请求级）**
  验收：每请求 append-only 记录 `(credential, trace_id, edge, target, bytes, result, timestamp)`；订阅 URL / token 脱敏（spec §8/§10）。
  实现：审计 ring 每条记录新增进程唯一 `trace_id`（`{boot_ms:hex}-{seq:hex}`）与共享 `TrafficFlow`；REST 视图物化实时 `bytes_out`/`bytes_in`，隧道全程不回填 ring、保持 append-only。凭证仅用户名前缀、session 独立、target 仅 `host:port`、error 仅错误类别，无 token/密码/payload。`GET /api/iroh/audit` 与 e2e 覆盖 trace_id/bytes/脱敏。注：为保证 trait 对象正确注入流量钩子，修复了 `Box<T>` 的 `ProxyConn` blanket impl 转发 `set_credential`/`set_traffic_flow`。
- [x] **OBS-02 计量与配额**
  验收：按 credential 汇总 bytes in/out，可导出作为配额/计费依据（spec §8）。
  实现：`QuotaConfig`（默认限额 + per-credential 覆盖，拨号前判定）默认告警型（超限记 `QuotaExceeded` 审计 + 告警、请求放行），`quota_enforce: true` 则拒绝（502 类错误）。配置入口 `quota_bytes` / `quota_enforce` / `quota_overrides`。新增 `GET /api/iroh/meters/export?format=csv|json` 导出字节总量与生效配额。单测覆盖判定/覆盖优先级/导出。
- [x] **OBS-03 出口漂移与重复出口治理**
  验收：edge 周期性重探 egress IP；变化时记录 `duplicate_of`、失效旧 IP 的 sticky binding 并告警（spec §6.3/§11）。
  实现：wire 新增 `CTRL_EGRESS_UPDATE` 控制帧，gateway 控制流改为常驻分派器（HELLO + 周期更新）。edge 按可配间隔（默认 5 分钟，`egress_reprobe_interval`）重探并经新控制流上报，probe 可注入。漂移时通过 observability 对已注册 pool 的 sticky store 执行 `invalidate_edge`（弱引用，不阻止 pool 释放），旧 IP 绑定不再复用。wire 往返 + 漂移失效单测 + gateway e2e 覆盖。
- [x] **OBS-04 告警体系**
  验收：edge 离线、出口漂移、duplicate exit 峰值、relay 比例高、sticky 失败、auth 封禁均可触发告警（spec §8）。
  实现：六类告警齐备。新增 `HighRelayRatio`（per-edge 有界滑动窗口 + 阈值，触发后锁存至回落）与 `AuthBanned`（`FailureLimiter::on_ban` 回调，meow-config 在 iroh feature 下接入，源 IP 掩码 /24、/64 后入告日志）。`GET /api/iroh/alerts` 已覆盖全部类别。真实数据源已接线：gateway `dial` 路径 `observe_link_sample()` 从 iroh 当前选中路径采样链路类型（relay 计 relay、直连计 direct、无选中路径跳过），`record_edge_link` 保留为注入口用于测试。无遗留代码缺口。
- [x] **OBS-05 管控面 drift 与聚合监控**
  验收：周期性 `GET /configs` 比对检测 drift（只报不覆盖）；canary 失败告警；fleet 流量/健康聚合基于 `/statistics` + `/traffic`（不依赖 501 的 `/metrics`）；时序数据留存（cluster §7/§11）。
  实现：`meow-control-plane` 的 `observability`（`AlertLog` 有界 append-only + broadcast 订阅，覆盖 instance_offline / drift_detected / canary_failure / node_delay_spike / subscription_expiry；`DriftDetector` 用 `ConfigFetcher` 抽象读回比对、**只报不覆盖**；`FleetAggregator` 有界时序留存 + totals/per_instance，源为 `/statistics`+`/traffic` 样本、不依赖 501 `/metrics`）+ `server`（`GET /api/v1/alerts`、`GET/POST /api/v1/metrics/fleet`、`POST /api/v1/drift/check`、`POST /api/v1/health/sweep`，canary 失败与 offline 在 handler 层注入告警，均写脱敏审计）。真实配置读回已接线：内核 `PUT /configs` 成功时记录所提交 YAML 的 SHA-256，新增 `GET /configs/hash` 读回（Bearer 认证）；管控面 `HttpConfigFetcher` 复用 `EndpointResolver` 经真实 HTTP 读回，`POST /api/v1/drift/check` 走 `spawn_blocking`。单测 + e2e 覆盖真实 PUT→hash、drift 翻转、unreachable、secret 脱敏。**agent 指标上报已接线**：agent 侧 `HttpCommandExecutor` 经真实 HTTP 访问本机 `external-controller`（Bearer 仅本地注入、错误脱敏），`MetricsCollector` 解析 `/statistics` 的累计字节（`uploadTotal`/`downloadTotal`，兼容 `/traffic` 的 `upTotal`/`downTotal` 与 snake_case）首样本建基线、后续算窗口增量，活跃连接取 `/connections`；`Agent::collect_metrics` 经 `AgentLink` 上报 `MetricsFrame`（新增 `traffic_up`/`traffic_down`/`active_connections`，`serde(default)` 兼容旧帧），`AgentHub::with_fleet` 把帧落成 `FleetSample` 喂入共享 `FleetAggregator`，`GET /api/v1/metrics/fleet` 与 `GET /api/v1/agents/{id}/metrics` 可见。单测覆盖增量/基准/计数器回绕/脱敏，e2e 起真实 axum kernel 验证 Bearer 头、真实采集→fleet 端点贯通、unreachable 优雅降级。生产 agent 周期采集由 `meow-cp-agent` 驱动（`heartbeat_interval_secs` / `metrics_interval_secs`），控制面周期 health/drift sweep 由 `meow-controller` 驱动。**遗留**：时序留存为内存有界环形缓冲，接 Prometheus/VictoriaMetrics 属部署配置。
- [x] **OBS-06 合规收口**
  验收：edge 所有者显式授权流程；ISP 与目标站 ToS 评估；日志最小化；密钥不写入配置、不进日志（spec §10）。
  实现：新增 `meow-iroh` 的 `compliance` 模块。生产 edge CLI 强制 `--owner-consent`（或 `MEOW_IROH_OWNER_CONSENT`）与 `--accepts-tos`（或 `MEOW_IROH_ACCEPTS_TOS=1`），`edge::run()` 在触碰密钥/网络前 fail-closed；授权只留一条最小化 append-only 审计标记（布尔 + trace_id，不采集身份/位置）。提供 `scan_plaintext_secret`（识别 `$ENV`/`secret:`/`env:`/argon2id/sha256 引用）、`redact_url_userinfo`（去订阅 URL userinfo）、`key_file_is_private`（0600 校验）工具函数与日志最小化不变量测试。库内构建的 edge 将门禁设为 opt-in，e2e 不受影响。**遗留**：ISP/ToS 的法律评估是流程工作，代码只提供声明入口与留痕；配置层静态明文密钥拦截以工具函数提供，未在通用 Clash 配置解析中强制以免误伤。
- [x] **OBS-07 指标导出与时序留存**（本轮新增，由 OBS-05 遗留扩展）
  验收：可抓取的指标端点；时序留存明确；接 TSDB 的路径清晰（cluster §11）。
  实现：数据面 `GET /api/iroh/metrics/prometheus` 暴露 per-credential bytes/requests、配额用量、告警计数、egress 变化、relay 比例；管控面 `GET /api/v1/metrics/prometheus`（viewer 可读）暴露 fleet totals/per-instance 流量与告警计数。均为 Prometheus v0.0.4 纯文本，`text/plain; version=0.0.4`，由纯函数渲染、不阻塞数据路径。凭证哈希为 `cred_<8hex>`、edge/实例 id 缩短或作不透明标签，无 token/用户名/完整 id/配置 hash 泄漏。两端均声明内存有界留存窗口；长期留存明确为用 Prometheus/VictoriaMetrics 抓取该端点（部署配置）。单测 + 两端 e2e 覆盖 content-type、指标行与脱敏。
- [x] **OBS-08 trace 贯通与日志最小化**（本轮新增，由 OBS-01/05 遗留扩展）
  验收：告警可回查同一 trace 的审计请求；日志最小化规则统一且有回归断言（spec §8/§10、cluster §7）。
  实现：数据面 `Alert` 增加可选 `trace_id`；dial 路径的 sticky 失败与配额告警与对应审计共用同一 trace id，其余告警保持无关联；`GET /api/iroh/alerts` 输出 `trace_id`。新增 `Alert::new`/`with_trace` 辅助。日志最小化不变量测试一次性钉死凭证/IP（`/24`、`/64` 掩码）/URL userinfo/明文密钥规则。管控面告警为实例级事件、无请求 trace，结构上不强行关联。

## 四、数据面路由与协议完整

- [x] **ROUTE-01 写 / 失效 REST 端点**
  验收：准入列表可增删（解决 config reload 不 evict 已移除 edge）、sticky 绑定可失效、可 KICK edge；四个端点已由 meow-api 测试覆盖。
- [x] **ROUTE-02 严格 sticky 模式**
  验收：可配置绑定 edge 失败时返回 502 而非换边；`sticky-strict: true` 已由 `strict_sticky_keeps_binding_after_failure` 覆盖（spec §6.2）。
- [x] **ROUTE-03 文档同步**
  验收：`crates/meow-iroh/README.md` 约束段已改为「已实现」并指向本清单。

## 五、集群管控面

- [x] **CP-01 实例注册与健康**
  验收：instance registry；`unknown → online → degraded → offline` 状态机；心跳 TTL；direct 与 agent 双模式（cluster §3/§4）。
  实现：`meow-control-plane` 的 `registry`（状态机 + TTL sweep + eligible 过滤）+ `server`（`/api/v1/instances` 注册/心跳/降级/列表/status/eligible）。agent 传输类型已在数据模型与注册入口支持，实际 mTLS agent 通道属 CP-04。
- [x] **CP-02 配置中心**
  验收：模板 + 变量渲染 + 内容 hash 版本 + diff + canary(1 实例) + 一键 rollback；`PUT /configs` 是冷重载，需按实例排队与维护窗口（cluster §5）。
  实现：`meow-control-plane` 的 `config`（模板/变量渲染 fail-closed/content-hash 版本/LCS diff）+ `rollout`（Actuator 抽象、canary→observe→full 状态机、last-known-good rollback、per-instance 串行队列、UTC 维护窗口）+ `server`（`/api/v1/templates` 保存/渲染/版本、`/api/v1/rollouts` 启动/进度/回滚）。**真实下发已实现**：`actuator` 模块提供 `HttpActuator`（`PUT /configs?force=true` 的 base64 payload + `POST /api/config/save` 持久化，Bearer secret 仅走 header、不进错误/审计），端点解析经 `EndpointResolver`（`StaticEndpoints` 显式配置 / `RegistryEndpoints` 从 registry 取 URL + 独立 secret map）；rollout/rollback handler 用 `spawn_blocking` 承载阻塞 HTTP，不占 tokio worker。`RecordingActuator` 保留作测试默认值。6 个 e2e 用真实 axum server 验证 payload/Bearer/force/save 顺序/失败短路/脱敏与 canary→full。**生产注入已落地**：`meow-controller` 从 `controller.json` 的 `kernel_endpoints` 装配 `StaticEndpoints`，每项 `base_url` 与 `secret`（`env`/`file` 引用，拒绝配置明文）注入 `HttpActuator`/`HttpOperationActuator`/`HttpConfigFetcher` 共享的 resolver；示例见 `deploy/controller/controller.json.example`，已填好的本地实例由 `deploy/controller/issue-material.sh` 生成（`--kernel-base-url` 指定实际 URL）。**剩余**：在生产实例上填写实际 URL 并运行签发脚本落盘 secret。
- [x] **CP-03 批量操作引擎**
  验收：`(action, target group, payload, concurrency, stop-on-error)` 扇出，逐实例 ok/error 结果，不假设跨实例原子性（cluster §6）。
  实现：`meow-control-plane` 的 `operation`（9 种 action + kernel endpoint 映射、tokio Semaphore 有界并发扇出、stop-on-error 不取消在途实例、逐实例 ok/error + message、peak_concurrency 可观测）+ `server`（`POST/GET /api/v1/operations`、`GET /{id}`，operator 触发、viewer 读，payload 脱敏审计）。**真实下发已实现**：`actuator` 模块的 `HttpOperationActuator` 把 9 种 action 映射为真实 REST 调用（PATCH /configs、PUT /api/proxy-groups/{name}/select、cache flush、provider/subscription refresh、DELETE /connections、PUT /configs），从 payload 提取 mode/level/group/name 并校验缺失字段，Bearer secret 仅走 header、transport 错误脱敏；复用 `EndpointResolver`（`StaticEndpoints`/`RegistryEndpoints`）与 CP-02 共享。engine 的 `execute` 把每个同步 actuator 调用移入 `spawn_blocking`，阻塞 HTTP 不占 tokio worker。`RecordingOperationActuator` 保留作测试默认值。5 个 e2e 用真实 axum server 验证 9 种 action 的 method/path/body/Bearer、缺字段短路、脱敏与并发扇出。生产注入复用 CP-02 的 `StaticEndpoints`（`controller.json` `kernel_endpoints`），无需单独配置。
- [x] **CP-04 agent 模式**
  验收：mTLS 长连接，heartbeat / command / metrics 三通道；密钥留在本机；NAT 后实例可注册并接受命令（cluster §3.2）。
  实现：`meow-control-plane` 的 `agent`（单条外连多路复用 hello/heartbeat/command/metrics，`request_id` 关联命令响应，controller secret 仅在 agent 侧经 `CommandExecutor` 本机使用、协议帧无 secret 字段，`AgentHub` 注册会话并把心跳喂入 CP-01 状态机）+ `server`（`GET /api/v1/agents` + 心跳/指标快照、`POST /{id}/command`，operator 触发、viewer 读、payload 脱敏审计）。`AgentLink` 抽象传输，`duplex` 提供进程内 e2e；`AgentLink::from_channels` 供 `meow-controller::tls_runtime::framed_link` 在真实 BoringSSL mTLS 流上承载 JSON 帧。**生产 daemon 已落地**：`meow-cp-agent` 周期发送 heartbeat、调用 `Agent::sample_metrics`（`spawn_blocking` 内执行本机 `/statistics`+`/connections`）上报 fleet 指标，并通过 `Agent::serve` 响应命令；断线与重连退避已实现。`tests/e2e_runtime.rs` 覆盖真实 mTLS 下的指标上报与命令下发。

---

## 六、站内积分账本（可选商业化功能，`meow-billing` P1）

- [x] **BILL-01 双分录账本与控制面接线**
  验收：gateway 侧 `TrafficFlow` 为唯一计费事实源；`trace_id` 幂等；整数积分守恒 `debit == credit + platform_fee`；拨号前预扣、隧道关闭按实结算；viewer 读 / operator 对账 / admin 冲正的 RBAC 与脱敏审计；Prometheus 指标；账本不可用时降级不阻塞转发（spec `meow-billing-p1.md`）。
  实现：`crates/meow-billing`（`WalLedger` 长度+CRC32 帧、`fsync`、坏尾截断重放；`Ledger` 的 reserve/capture/release/TTL sweep/冲正/对账；`api` 提供 `/api/v1/billing/accounts/{id}`、`.../entries`、`/events/{trace_id}`、`/reconcile`、`.../adjust`、`/metrics/prometheus`）。`meow-common::BillingSink` 契约下沉使数据面不依赖账本；`meow-iroh` 在 `dial_tcp` 提前生成 `trace_id` 并串接 `check_quota → reserve → audit → BillingConn`，`ChannelBillingSink` 有界队列把 WAL fsync 移出转发路径，队列满/故障只发 `BillingBackpressure`/`BillingUnavailable` 告警并降级。`meow-control-plane::actuator::HttpAuditFetcher` 从内核 `/api/iroh/audit` + `/api/iroh/alerts` 取对账事实与降级计数；`meow-controller` 按 `controller.json` 的 `billing` 段（默认关闭）装配 WAL、注入 sink、挂载路由、周期释放过期预扣。示例见 `deploy/controller/controller.json.example`，`issue-material.sh` 生成的本地配置含默认关闭的同名段。
  **P2 进展**：P2-1 跨进程计费 ingest 已完成（spec `meow-billing-p2-plan.md`）：`meow-billing` 提供 `/api/v1/billing/ingest/{reserve,finalize,release}`（专用 ingest token，与 RBAC 分离，未配置不挂载）；`meow-iroh::RemoteBillingSink` 在独立线程同步执行 HTTP 预扣、finalize/release 失败先持久化 spool 再按间隔或重启重放（`trace_id` 幂等），`BillingSink::fail_closed` 可切拒绝拨号；`meow` 内核按 `MEOW_BILLING_ENDPOINT` / `MEOW_BILLING_TOKEN(_FILE)` / `MEOW_BILLING_CA_CERT` / `MEOW_BILLING_SPOOL` 等环境变量装配；controller 以 `billing.ingest_token`（`SecretRef`）启用 ingest；`issue-material.sh` 生成 `secrets/ingest.token`，`e2e_runtime.rs` 验证真实 BoringSSL HTTPS + CA 校验下的远程结算。**P2-2 权威 owner 归属与授权协议已完成**：`InstanceRegistry` 持有版本化 owner 协议（`agreement_version=residential-edge-v1`、接受/撤销时间与操作者、append-only `bind/change/revoke` 历史），持久化到 `billing.wal_dir/ownership.json`（0600、原子重写，`billing.ownership_file` 可覆盖），旧 `billing.edge_owners` 仅作无持久记录 edge 的一次性 seed；账本按 `event.start_ts_ms` 的生效区间归属 provider，归属变更/撤销不重写历史分录；新增 RBAC API `GET /api/v1/billing/edges`、`GET .../edges/{id}`、`POST .../edges/{id}/owner`（operator）、`POST .../edges/{id}/revoke`（admin，必填 reason），全部脱敏审计；ingest 新增 `GET /api/v1/billing/ingest/edges/authorized`，controller 进程内与独立 gateway 的 `RemoteBillingSink` 均同步授权集，`ResidentialPoolGroup` 与 sticky 只选择授权 edge，撤销后在下次同步立即可见并停止派单。**P2-3 反作弊与风控护栏已完成**（spec `meow-billing-p2-plan.md` §7）：`billing.risk` 提供整数限额（每 edge 日计分上限、每账户日预扣上限、单隧道最大字节、并发隧道、速度/循环窗口、突发阈值、新账户/edge 信任冻结期）；账本分录扩展向后兼容的 `state: pending|mature`、`EntryKind::Mature` 与 `source_seq`，新账户/edge 的 provider 积分先入 pending（`available = balance - hold - pending`），`mature_pending` 周期解冻（T+1 默认 24h），负向冲正可扣回冻结余额且不破坏守恒，旧 WAL 直接重放为 mature；同主体拦截扩展到 `IdentityGraph`（owner/edge/credential/credential_group/device/egress_ip 映射到 subject，冲突 fail-closed），持久化到 `billing.wal_dir/identities.json`（`billing.identities_file` 可覆盖，0600）；`RiskRejected` 在 ingest 映射 `429 risk_rejected`，gateway 直接拒绝拨号并写 `QuotaExceeded`；同主体/超隧道字节/突发/高频/对偶循环只释放预扣不计分，日计分上限截断 credit 并保持 `debit = credit + fee`；新增 `GET /api/v1/billing/risk/{identities,policy}`、`POST .../identities`（operator）、`POST .../identities/unlink`（admin）及脱敏审计；账户响应暴露 `pending`，Prometheus 增加 `meow_billing_pending_points`、`meow_billing_risk_rejections`；`e2e_risk.rs` 覆盖 API/审计/同主体/429/重启持久化与解冻。**P2-4 质量与地区差异化定价已完成**（spec `meow-billing-p2-plan.md` §8）：`meow-billing::rates` 提供版本化 `RateCard`（`effective_from_ts_ms` 严格递增、v1 `p1-flat` 基线、已生效版本不可变）与整数基点定价——消费侧 `consumer_points_per_mib` × tier 系数，供给侧 `provider_points_per_mib` × 地区稀缺度 × UTC 时段 × 质量（成功率缺口、延迟超基线、relay 比例、掉线率，整数 bps 扣减并设下限），`billable_basis` 可选 `total` 或 `downlink`（只算 `bytes_in`），`debit = credit + fee` 全程整数守恒；账本按 `event.start_ts_ms` 选卡并将 `rate_version`/`rated_bytes`/双系数写入分录（旧 WAL 缺省 v1/1.0x 重放不变），`settlement` 暴露费率决策并支持按旧卡 `recompute`；新增 `GET /api/v1/billing/rates`、`GET .../rates/{version}`（viewer），`POST/PUT/DELETE .../rates` 与 `PUT .../pricing/{tiers,regions}`（admin），`PUT .../pricing/quality/{edge_id}`（operator），全部写脱敏审计（`billing.rate.*`、`billing.pricing.*`），Prometheus 暴露 `meow_billing_rate_version` 与带版本/计费口径标签的 `meow_billing_rate_info`；controller 以 `billing.rates_file`（默认 `wal_dir/rates.json`，0600、原子重写、损坏 fail-closed）持久化并与账本共享同一 `RateTable`；`e2e_pricing.rs` 覆盖 CRUD/RBAC/审计/生效锁、重启持久化与差异化结算，`tests/pricing.rs` 覆盖旧费率重算与 WAL 重放一致。**P2-5 住宅 IP 真实性校验与合规收口已完成**（spec `meow-billing-p2-plan.md` §9）：`meow-billing::authenticity` 提供可插拔离线 `IpClassifier`（`NetworkDirectory` 最长前缀 CIDR 表，JSON `version=1`，未命中 fail-closed 为 `unknown`）、`NetworkKind` 与拒绝原因（机房 ASN、代理/VPN、未分类、重复出口、未接受条款、人工暂停）、`AuthenticityPolicy`（`require_verification` 默认 true、`terms_version` 默认 `residential-use-v1`、归一化的 `blocked_domains`）；`EdgeAuthenticityStore` 根据上报分类出口 IP，拒绝一 IP 多 edge 重复出口，提供人工 `review`（`eligible` 恢复/`ineligible` 暂停，仅当前 IP）、版本化条款接受/撤销与策略更新，全部决策写脱敏 `EligibilityEvent`（仅 `/24` 或 `/64` 掩码）并可由 `ineligible_spans` 推导不可用区间；账本新增 `set_edge_ineligible_spans`/`edge_eligible_at`，`finalize` 对 `start_ts_ms` 时不可用 edge 只释放预扣（`release` 原因 `compliance:ineligible`）不计分，Prometheus 增 `meow_billing_compliance_rejections`；新增 API `GET/PUT /api/v1/billing/compliance/policy`、`GET .../compliance/edges[/{edge_id}]`、`POST .../edges/{edge_id}/terms`（operator）、`POST .../terms/revoke` 与 `POST .../review`（admin）、`POST /api/v1/billing/ingest/edges/{edge_id}/egress`（ingest token），授权列表增加 `blocked_domains`/`require_verification`/`terms_version` 并过滤不合规 edge，动作 `billing.compliance.*` 全量脱敏审计；`meow-iroh` 同步并进程级安装黑名单，`dial_tcp` 在 quota/reserve 前拒绝黑名单目标（`Blocked` 审计、不冻结积分）；controller 以 `billing.authenticity_file`（默认 `wal_dir/authenticity.json`，0700/0600 原子重写、损坏 fail-closed）持久化并重放 spans、同步网关授权集/黑名单，`billing.authenticity` 配置网络表与策略（非法配置/网络表 fail-closed）；`e2e_authenticity.rs` 与单测/集成测试覆盖严格模式、机房/代理/重复出口拒绝、人工恢复/暂停、条款与策略生命周期、黑名单同步、脱敏审计、重启持久化与账本合规释放。**P2-6 定时对账、报表与可观测已完成**（spec `meow-billing-p2-plan.md` §10）：`meow-billing::report` 提供纯函数日结报表（按 UTC 日聚合 `total_debits/total_credits/platform_fees/matured_points/matured_lots` 与 top provider/consumer，`balanced = total_debits == total_credits + platform_fees`）与 `utc_date`/`parse_utc_date`，`GET /api/v1/billing/reports/daily?day=YYYY-MM-DD`（默认上一 UTC 日，非法日期 400）可随时由账本重算复现；controller `BillingRuntime::attach` 新增周期对账任务（`billing.reconcile_interval_secs` 默认 300s，内核 audit 与账本差异发 `AlertKind::BillingReconcileDrift`/`billing_reconcile_drift` 告警并写 `billing.reconcile` 审计，只报不自动补账）与日结任务（`billing.report_interval_secs` 默认 3600s，写 `billing.report.daily` 审计与日志），`Some(0)` 配置校验拒绝；Prometheus 新增 `meow_billing_pending_lots`、`meow_billing_matured_points`、`meow_billing_matured_lots`、`meow_billing_ingest_{requests,failures,auth_failures}`（ingest 外层中间件计数）与网关侧 `meow_billing_ingest_{pending,spooled_total,delivered_total,dropped_total,errors_total}`；冻结/解冻仍由既有 sweep 任务（`sweep_expired` + `mature_pending`）执行并可由上述指标观测；`e2e_operations.rs` 覆盖周期漂移告警与审计、日结任务/端点复现、指标随解冻与 ingest 变化；`docs/runbooks/billing.md`、`controller.json.example` 与 `issue-material.sh` 已同步两个周期配置。**剩余（物理环境与运维）**：网关侧当前仅同步授权集与黑名单，出口 IP 需由外部心跳/运维携带 `egress_ip` 调 ingest egress API 上报，离线 `networks.json` 需运维按 ASN/BGP 数据生成维护；OBS 管道需以 operator token 将各 edge 质量指标推送至 `PUT /api/v1/billing/pricing/quality/{edge}`（账本不主动抓取内核指标）；生产主机启用 `billing.enabled` 并配置 `wal_dir`、`edge_owners`（bootstrap）、`grants`、`ingest_token`、`ownership_file`、`identities_file`、`rates_file`、`authenticity_file`、`authenticity`、`risk`、`reconcile_interval_secs`、`report_interval_secs` 后抓取控制面与各网关指标到 Prometheus/VictoriaMetrics 并按 runbook 配置告警；分离部署的每个 gateway 需配置 `MEOW_BILLING_*` 并共享同一 controller 账本。积分仅站内闭环，不提现、不交易。

---

## 七、上线顺序建议

0. **生产运行时装配**（已完成）：先运行 `deploy/controller/issue-material.sh --server-name <生产 FQDN> --out-dir /etc/meow-controller` 签发 CA/证书/secret 并生成填好路径的 `controller.json` / `agent.json`，再启动 `meow-controller --config .../controller.json` 与 `meow-cp-agent --config .../agent.json`；secret 仅走 env/file 引用，HTTPS/mTLS 由 BoringSSL 提供。
1. **数据面可信**：SEC-01/02 → UP-01/02/03/04 → OBS-01/02/03/04 → ROUTE-01/02 → ROUTE-03
2. **管控面补齐**：SEC-04 → CP-01 → CP-02 → CP-03 → CP-04 → SEC-03 → OBS-05
3. **合规收口与可观测增强**：OBS-06 → OBS-07 → OBS-08 → 全量勾验
4. **可选商业化**（不影响代理转发上线）：BILL-01 启用 `billing.enabled` 并配置 WAL/owner/grants/`ingest_token` → 站内侧灰度对账 → P2-1 跨进程 ingest（已完成）→ P2-2 归属与授权（已完成）→ P2-3 风控（已完成）→ P2-4 定价（已完成）→ P2-5 IP 校验（已完成）→ P2-6 运营化（已完成）

内部灰度可在第 1 步完成后启动；对外商业化需第 0、1、2 步全部完成（含 UP-01~04 物理真机执行与生产证书/secret 填写）；第 3 步是发布闸门。

## 八、平台化生产闭环（P0 / P1 / P2）

以下为 MewEdge 平台化后的消费闭环与生产配套状态；设计见 `docs/specs/consumption-loop-design.md`，运维见 `docs/runbooks/billing.md`、`docs/runbooks/release-signing.md`、`docs/runbooks/backup-restore.md`。

- [x] **P0 消费闭环**：P0-1 消费凭证接入网关鉴权（双摘要、ingest 授权同步、入站验密、权威 `credential_hash`、轮换/吊销与 C6 二次校验）、P0-2 账本原子划转、P0-3 连接配置与按日用量接口及 `/portal` 界面（`ced9812c` 前的 `277db8d1`、`ced9812c`）。
- [x] **P1 运营与体验闭环**：站内通知与订阅偏好、用户侧 UTC 日对账与争议窗口、版本化条款/积分规则/公告发布与过渡期、自助邀请限额与防刷，以及 `/portal` 九分区与 `/console` 条款与公告分区（`ced9812c`）。
- [x] **P2-1 三平台打包与更新签名校验**（`448f1717`）：`scripts/release/sign-release.sh`、`verify-release.sh`、`meow_common::release_manifest`（客户端内置公钥）、`release.yml` 强制签名门禁、`platform-site/download.html#verify` 用户校验指引。
- [x] **P2-2 备份与恢复演练**（`68db9815`）：`scripts/release/backup-state.sh`、`restore-state.sh`、`drill-backup-restore.sh`，覆盖 `ledger.wal` 与 0600 JSON 状态、AES-256-CBC + HMAC 加密、原子恢复与回滚副本、篡改与权限拒绝。
- [x] **P2-3 正式域名与公示配置模板**：`deploy/controller/production.json.example`（含 `portal_endpoint`、`self_invite_gateway_id` 占位与启动 fail-closed 校验）、`platform-site/terms.html` 第 10 节运营主体/投诉渠道公示位、`platform-site/README.md` 正式域名反代与衔接说明。
- [ ] **生产物理放行项（需人工执行，不依赖访谈）**：
  1. 以真实 FQDN 运行 `deploy/controller/issue-material.sh --server-name <生产 FQDN>` 签发 TLS/mTLS 材料并分发 0600 secret；
  2. 替换 `production.json.example` 中的 `*.example`、消费网关 `self_invite_gateway_id` 为真实 64-hex edge id，设置 `MEOW_RELEASE_SIGNING_KEY` 与 `MEOW_BACKUP_PASSPHRASE`；
  3. 在官网各页补 `canonical`/`og:url` 绝对地址，替换 `terms.html` 第 10 节运营主体、统一社会信用代码/备案、客服与投诉邮箱并完成法务复核；
  4. 执行一次真实环境备份恢复演练与首个带签名 Release 发布；
  5. 完成 UP-01~04 真机与长稳验证（见 §一）。
  执行口径与 fail-closed 预检见 `docs/runbooks/production-release-gate.md` 与 `scripts/release/production-preflight.sh`；桌面消费模式 G1 真机见 `docs/runbooks/g1-consumer-gate.md`。
