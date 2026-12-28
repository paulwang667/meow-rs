# Spec: 端上用户一步到位入网与「一个账号、一个钱包、双重身份」模型

Status: Active (2026-12-23)
Scope: 在 P1/P2 站内积分闭环之上，把住宅 IP 提供方（端上用户）的接入方式从「运维式配置」升级为「安装即入网」，并明确同一用户同时作为流量贡献者与消费者的身份、钱包与反作弊规则。
依赖：`meow-billing-p1.md`、`meow-billing-p2-plan.md`（P2-1～P2-6）、`residential-edge-pool.md`。

## 1. 目标与原则

P2 已把计费、归属授权、风控、定价、合规与运营报表补齐，但端上用户仍需自行获取 `meow` 二进制、生成并抄送 64 位 EndpointId、手填 6 个启动参数/环境变量、自配常驻服务，平台侧还要手工串联 allow-list、owner 绑定、条款接受、出口 IP 上报等 5 个 API。这不是普通家庭用户能接受的门槛。

本计划的目标是把用户侧体验收敛为**三步、两分钟、零命令行**，同时**不降低任何合规与反作弊底线**：

1. 用户从「运维」变成「装一个 App 的普通人」：不接触 EndpointId、token、relay、ASN、条款版本等术语。
2. 显式同意、版本化条款、ISP/目标站 ToS、`StrictAcl`、住宅 IP 离线分类、脱敏审计、P2-3 风控与 P2-5 合规闸门全部保留；降的是操作复杂度，不是合规强度。
3. 一个自然人可以同时是贡献者与消费者，但**自交易永远不计分**（P2-3 既有底线），积分始终仅站内闭环、不提现、不交易。

## 2. 一步到位的用户旅程（目标体验）

| 步骤 | 用户动作 | 系统自动完成 |
|---|---|---|
| 1. 安装 | 双击 Windows `.exe` / macOS `.dmg` / Linux `.deb`，下一步到完成；免管理员权限 | 安装用户级后台服务与原生 GUI 控制面板（fenestra，无 WebView） |
| 2. 入网 | 粘贴邀请码或完整邀请链接（也可手动输入），阅读一页大白话用途与隐私说明与本次将记录的协议/条款版本，点一次「同意并开启」 | 凭一次性邀请码换取 bootstrap 配置；生成/保存 32 字节密钥；自动完成 owner 绑定、版本化条款接受、身份图谱主体绑定、出口 IP 首次上报与合规分类、网关准入登记 |
| 3. 使用 | 打开控制面板查看「运行状态 / 可用积分 / 明日可用 / 今日贡献」，随时暂停或「退出并撤销授权」；**关闭窗口不影响后台服务继续运行** | 自动优选 relay（`wss` 回退、自建优先）、断线自愈、出口 IP 周期上报、后台常驻与自动更新 |

用户看到的世界只有：状态（运行中 / 暂停 / 异常一句人话）、三个数字、暂停/明细/退出三个操作，以及一行隐私说明「不访问你的局域网，不记录浏览内容，积分仅站内闭环」。异常（机房 IP、重复出口、条款升级）给人话提示与一键申诉入口，不暴露错误码。

**GUI 与后台服务的解耦**：「常驻」由阶段 1 已落地的用户级后台服务承担，GUI 仅作为可随时打开/关闭的控制面板，通过仅监听 `127.0.0.1` 的带令牌状态接口与后台服务通信。fenestra 本身不提供系统托盘（`tray-icon` 在其设计里仍处于 deferred 状态），因此托盘由 `meow-edge-gui` 在 macOS/Windows 上以 `tray-icon` 独立叠加（打开/隐藏主界面、暂停/继续贡献、退出控制台）；Linux 构建保持无 GTK 依赖时不启用托盘。这样三平台都满足「关掉窗口继续贡献」，托盘只是便利入口而不是常驻前提。

## 3. 「一个账号、一个钱包、双重身份」模型

### 3.1 账户与主体

账本天然按「一个自然人、两个角色账户」建模（P2-2/P2-3 既有实现）：

| 角色 | 账户 | 记账方向 |
|---|---|---|
| 消费者 | `consumer:<credential_hash>` | `reserve` 预扣、`Capture` 扣减 |
| 贡献者 | `provider:<owner_id>` | 按事件 `start_ts_ms` 的 edge 归属解析，`Credit` 入账 |

`IdentityGraph` 把 `credential`、`owner`、`edge`、`device`、`egress_ip`、`credential_group` 映射到同一个 `subject_id`（1..=128 字符、无空白）；同一标识绑定到不同 subject 视为冲突并 fail-closed。一个用户可同时持有 `consumer:*` 与 `provider:*`，通过 `subject_id` 关联为同一主体。

### 3.2 自交易不计分（不可降的底线）

`Ledger::finalize` 调用 `IdentityGraph::same_subject(credential_hash, owner_id, edge_id)`（同时覆盖 `credential_hash == owner_id` 的旧规则），命中即走 `release_for_risk`，原因 `risk:same_subject`：只追加 `Reservation|Release`，不写 `Capture`/`Credit`/`PlatformFee`，不计入 `settled_events`，不产生任何可消费积分。

因此：
- **允许**：用自己贡献赚来的积分，消费**其他用户**的 edge；积分在同一站内闭环内从 `provider:<他人>` 流向 `consumer:<自己>`。
- **禁止**：消费**自己**的 edge 给自己加分（包括通过设备、出口 IP、凭证组等任一关联标识识别出的同一主体）。高频与对偶循环检测使用 `consumer_entity`/`provider_entity`，绑定同一 `subject_id` 后也会自动归并到同一主体。

### 3.3 入网时自动绑定身份（防刷关键）

`same_subject` 只比对已连接的标识。若用户换了 consumer 凭证却未把它链到自己的 `subject_id`，就会被当作另一主体、绕过自交易拦截。因此入网编排必须自动、幂等地完成：

- `subject_id ← owner:<owner_id>`
- `subject_id ← edge:<endpoint_id>`
- `subject_id ← credential:<credential_hash>`（当邀请码绑定了消费凭证时）
- 若已有链接指向不同 subject，则整笔 join 失败（fail-closed），不部分写入。

### 3.4 冻结期与钱包展示

新账户/新 edge 的贡献积分默认进入 `pending`（默认 24h），`available = balance - hold - pending`；因此刚贡献的积分不能立刻消费。界面主卡片按「可用积分 / 明日可用（冻结中）/ 今日贡献」排序，并在下方注明「可用 + 冻结中（+ 暂扣中）= 账户余额；累计获得 T」与明细页口径，让用户理解这是风控设计而非余额故障。自交易在界面上提示「自己的节点不产生积分」，不报错、不升级告警。

### 3.5 统一钱包视图与消费侧入口（后续阶段）

当前代码尚缺、由阶段 2/3 补齐：
- **按主体的统一钱包视图**：合并同一 `subject_id` 下 `consumer:*` 与 `provider:*` 的余额、流水与日结报表（现有 `DailyReport` 仅分别列 `top_providers`/`top_consumers`）。
- **消费侧自助入口**：贡献者用站内积分购买流量/套餐并获取带 targeting 的消费凭证（现有 Clash 用户名 targeting 由平台签发）。
- **产品口径入协议**：同意页写明「可同时贡献与消费、自交易不计分、积分仅站内闭环不提现不交易」。

## 4. 阶段划分与验收

### 阶段 1：后端闭环 — 已完成（2026-12-23）

目标：用户从「7 步手工」收敛为「扫码 + 一条命令」，平台侧从 5 个手工 API 收敛为「签发一个邀请码」。

- 平台一次性邀请码：高熵随机码、仅存 SHA-256、TTL、使用次数上限、可撤销、绑定 `owner_id`/`subject_id`/可选 `credential_hash`/`edge_id` 与 bootstrap 配置（`gateway_id`、`relay_urls`）。
- `POST /api/v1/billing/join`（公开，凭邀请码鉴权）：提交 `invite_code` + `endpoint_id` + 可选 `egress_ip`，原子编排 owner 绑定、版本化条款接受、身份图谱自动绑定、出口 IP 首次上报与合规分类，返回 bootstrap 与脱敏资格视图；幂等重入、冲突 fail-closed、全量脱敏审计。
- 管理 API：`POST /api/v1/billing/invites`（admin 签发，明文码仅返回一次）、`GET /api/v1/billing/invites`（viewer 脱敏列表）、`POST /api/v1/billing/invites/{code_hash}/revoke`（admin 撤销）。
- 持久化：controller 以 0700 目录/0600 文件、原子重写 + fsync 保存邀请码状态，重启后不丢失、撤销不复活。
- edge：出口 IP 周期自动上报（复用 P2-5 `POST /api/v1/billing/ingest/edges/{edge_id}/egress`）、探测 URL 可配；`meow iroh-join <邀请码或 URL>` 生成密钥、调用 join、写入本地 `edge.json`（0600）并支持安装用户级后台服务。
- 验收：邀请码签发→一条命令入网→自动 owner/条款/身份/出口合规落库→edge 出现于授权集→按账本正常结算且自交易不计分；过期/撤销/冲突/非法 id 全部拒绝且留审计；重启后邀请码状态与服务保持。
- 落地记录（2026-12-23）：
  - `meow-billing::onboarding`：`InviteStore`、`MemoryInviteStore`、`issue_invite`/`revoke_invite`/`complete_join`；`inv-<36 hex>` 高熵邀请码仅存 SHA-256（TTL、次数上限、可撤销、绑定 owner/subject/可选 credential_hash/edge_id 与 bootstrap），`rpt-<36 hex>` 每 edge 出口上报 token 仅存哈希且 join 时轮换；审计动作 `billing.invite.issue`、`billing.invite.revoke`、`billing.edge.join` 不含明文 secret 与原始 IP。
  - API：`POST /api/v1/billing/join`（公开凭邀请码，合并于 `billing_join_router`，不挂 RBAC 或 ingest token）、`POST/GET /api/v1/billing/invites`、`POST /api/v1/billing/invites/{code_hash}/revoke`；`BillingIngestAuth::authorize_egress_report` 使 `report_token` 仅可用于该 edge 的 `POST .../ingest/edges/{edge_id}/egress`，不能调用 reserve/finalize。
  - Controller：`billing.invites_file`（默认 `wal_dir/invites.json`）由 `ControllerInviteStore` 以 0700/0600 原子重写 + fsync 持久化，损坏/版本不符启动 fail-closed；`BillingRuntime.join_router` 在 `serve_state` 合并。
  - edge：`meow-iroh::egress::spawn_egress_reporter` 专用 OS 线程按 300s 周期探测并上报出口 IP（支持 `--egress-probe-url`/`MEOW_IROH_EGRESS_PROBE_URL` 与 CA 证书）；`meow-iroh::onboarding` 提供 `parse_invite_arg`/`join_invite`/`EdgeConfigFile` 持久化（0600）；`meow` CLI 新增 `iroh-join <invite-url-or-code> --accept [--install-service]`（可安装用户级 systemd user / launchd / Windows 计划任务）与 `iroh-edge --config <edge.json>` 零参数启动。
  - 测试：`meow-billing` `onboarding` 单测与 `tests/api.rs` 邀请码/公开 join/RBAC/撤销流程；`meow-iroh` 出口阻塞探测、配置校验与 `edge.json` 0600 单测；`meow-controller` `tests/e2e_onboarding.rs` 覆盖签发→公开 join→owner/条款/身份绑定→per-edge 出口上报鉴权边界→令牌轮换→撤销→重启持久化。

### 阶段 2：桌面 GUI MVP（用户零命令行）— 已完成（2026-12-23）

GUI 采用 **fenestra**（`/Volumes/ext-data/projects/fenestra`）纯 Rust 原生框架：winit + wgpu + vello + parley + taffy，无 WebView、无 HTML/CSS、无 Node 运行时。已实现邀请码/邀请链接入网页、一页条款说明与实时版本确认、主窗口（运行状态/可用积分/明日可用/今日贡献/贡献开关/明细/退出并撤销授权）、深浅主题持久化与后台服务桥接；`meow-edge-gui` 可直接编译运行于 Windows/macOS/Linux（三平台安装包与自动更新签名留待发布工程）。用户不再接触终端；后台常驻由阶段 1 的用户级服务负责（见 §2 解耦说明与 §7）。

### 阶段 3：运营完善

自助页、申诉工单、条款升级重确认、按主体的统一钱包视图、消费侧自助下单与积分激励展示。其中自然人账号（入网自动建账号 + 设备凭证 + 一键配对码，普通用户不使用 OTP）、`wlt-` 降级为设备凭证、存量归属认领与 `/portal` 解冻的详细设计见 `docs/specs/account-system-design.md`；阶段 A 账号后端基座、阶段 B 门户解冻与阶段 C 客户端/运营打通已实施。

## 5. 阶段 1 技术落点（已实现）

- `crates/meow-billing/src/onboarding.rs`（新）：`InviteStore` trait、`Invite`、`InviteBootstrap`、`JoinResponse`、`issue_invite`/`revoke_invite`/`complete_join` 编排逻辑与内存实现；邀请码明文不落盘、不进日志与审计。
- `crates/meow-billing/src/api.rs`：`POST /api/v1/billing/join`（公开，邀请码即凭证）、`POST/GET /api/v1/billing/invites`、`POST /api/v1/billing/invites/{code_hash}/revoke`；审计动作 `billing.invite.issue`、`billing.invite.revoke`、`billing.edge.join`，diff 仅含掩码 IP、subject 摘要与结果。
- `crates/meow-controller/src/billing.rs`：durable `ControllerInviteStore`（`billing.invites_file`，默认 `wal_dir/invites.json`）与 `BillingApiState` 装配；配置样例与签发脚本同步。
- `crates/meow-iroh/src/edge.rs`：出口 IP 周期自动上报与 `--egress-probe-url` / `MEOW_IROH_EGRESS_PROBE_URL`；`crates/meow-app/src/main.rs`：`iroh-join` 与用户级 edge 服务安装/状态/卸载子命令。
- 测试：`meow-billing` 邀请码生命周期/幂等/冲突与 API 测试；`meow-iroh` 出口上报单测与集成测试；`meow-controller` e2e 覆盖签发→join→授权→结算→自交易拦截→重启持久化。

## 6. 风险与边界

- 邀请码是入网唯一入口，因此同时是授权与防刷边界：必须高熵、短 TTL、可撤销、限次，撤销后边缘立即失效（下次授权同步/结算时生效）。
- 自动安装服务与自动更新必须具备签名/来源校验，避免把供应链风险随「一步到位」一起放大。
- 降门槛不改变 `StrictAcl`、出口 IP 离线分类与审计最小化；`networks.json` 仍由运维按 ASN/BGP 数据维护。
- GUI 与后台服务通过本机回环接口通信时必须带随机令牌且仅绑定 `127.0.0.1`，防止本机其他进程调用暂停/退出/撤销授权；安装包与自动更新包需签名校验。

## 7. 阶段 2 GUI 技术落点（fenestra）

框架选型：**fenestra 0.41.0**（MIT OR Apache-2.0，rust-version 1.88，edition 2024，`/Volumes/ext-data/projects/fenestra`）。以 `fenestra` facade crate 为单一入口（`pub use fenestra_core::*`、`fenestra_kit`、`fenestra_shell::WindowOptions`），本地联调可通过 `[patch.crates-io] fenestra = { path = "/Volumes/ext-data/projects/fenestra/fenestra" }` 指向该 checkout，发布构建使用 crates.io `fenestra = "0.41"`。

- **工程结构**：新增 `crates/meow-edge-gui`（`meow-edge-gui` 二进制，或由 `meow-app` 的 `gui` feature 拉起），只依赖 `fenestra`、`meow-iroh::onboarding` 与轻量 HTTP 客户端；不引入 Tauri/WebView/Node。
- **应用模型**：Elm 式 `App` trait（`update`/`view`，`update_with -> Cmd<Msg>`、`init_cmd`、`subscriptions`、`windows`）。`Cmd::task` 在后台线程调用 `meow iroh-join`、读取 `~/.meow/edge.json` 与查询本地回环状态接口并通过 `Proxy<Msg>` 回传；`Sub::every` 3s 周期轮询状态（运行中/暂停/异常、今日贡献、明日可用、可用积分）与钱包汇总；主窗口与明细页作为同一窗口内的 `Screen` 切换。主题由 `Theme` 从单一强调色生成，深浅色切换一次完成并持久化到 `~/.meow/gui-prefs.json`（0600）。
- **控件映射**：`text_input`（邀请码或完整邀请链接：内嵌链接前缀与清空图标按钮，有内容时才出现清空；平台地址默认折叠在「修改」后）、`switch`（贡献开关）、自绘等宽指标卡（可用积分/明日可用/今日贡献，主卡用强调色微染底 + `accent_text` 主数字）、`button` 与 `design::icon_action`（Primary/Secondary/Ghost/Danger，主操作与强确认用 `ControlSize::Lg`，次操作配 16px 线性图标）、`icons`（fenestra 内置 Lucide 子集统一图标词汇：品牌、主题切换、粘贴、明细、退出、返回、启动服务、外部链接、页脚隐私锁）、`hyperlink`（打开平台条款网页）、`modal`（退出并撤销授权二次确认）、`scroll_y`（小窗口滚动容错）、状态行、图标横幅与 live 语义承载运行状态和就近错误提示，`WindowOptions::icon` 设置 RGBA8 窗口图标；`fenestra/1` JSON 描述格式可用于快速迭代页面草图（`fenestra render` / `fenestra preview`）。
- **服务解耦与平台边界**：常驻由阶段 1 用户级服务（systemd user / launchd / Windows 计划任务）独立承担，GUI 关闭不影响服务；GUI 只经 `127.0.0.1` 带令牌接口读写状态，不直接持有 edge 密钥。fenestra 的 `App::menu()` 仅 macOS 通过 muda 附着、托盘图标处于 deferred 状态，故托盘作为独立 `tray-icon` 增强叠加在 `meow-edge-gui`（`tray.rs`），不改 GUI 的 `App` 状态机；托盘菜单只发普通 `Msg`（打开/隐藏主界面、暂停/继续、退出控制台），Linux 保持无 GTK 依赖的构建。
- **验证能力**：利用 `fenestra-shell` 的无头渲染（`render_element`/`render_app`、`Harness` + `SyntheticEvent`、`by::role(..).name(..)` 语义查询与无障碍树断言）在 CI 无显示器的环境下验证入网页、条款页、主窗口与交互消息，并做 golden PNG 比对；中文/CJK 字形与完整玻璃效果需在真实窗口确认（无头路径仅嵌入拉丁字体、固定 reduced motion）。

### 阶段 2 落地记录（2026-12-23）

- 依赖：按确认采用本地 path 依赖 `fenestra = { path = "/Volumes/ext-data/projects/fenestra/fenestra" }`（0.41.0）；UI 代码模式参考 `/Volumes/ext-data/projects/wechat-ui/native`（`Model`/`Msg`/`App`、自绘顶栏与 `Harness` 无头验证）。
- `crates/meow-edge-gui`（新）：`types.rs`（`Screen`/`LocalConfig`/`WalletInfo`/`JoinTerms`）、`bridge.rs`（`Bridge` trait 与 `RealBridge`：读写 `~/.meow/edge.json` 与 `~/.meow/gui-prefs.json`、调用 join/join terms/钱包/自助撤销 API、发本地控制命令、读取系统剪贴板、打开外部链接）、`clipboard.rs`（arboard 跨平台系统剪贴板读取，不依赖 `pbpaste`/PowerShell/`wl-paste`/`xclip`，不记录内容）、`prefs.rs`（主题偏好 0600 原子写入）、`tray.rs`（macOS/Windows `tray-icon` 系统托盘：状态行、打开/隐藏主界面、暂停/继续贡献、退出控制台；首次 tick 建图标，Linux 无操作）、`design.rs`（间距/圆角/字号 token、`TOP_BAR_H`/`FOOTER_H`/`CHROME_BLUR`、行盒与骨架尺寸 token、`PAGE_ENTER_RISE`、`refined_theme` 配色、主卡微染底、`chrome_fill`/`glass_chrome` 磨砂窗框、`IconAction` 图标按钮）、`icons.rs`（统一线性图标词汇）、`views.rs`（入网/条款/主窗口/明细、全中文人话文案、隐私一行说明、等宽指标卡与可用/冻结/余额说明、加载骨架与屏幕入场、内容从磨砂顶栏/页脚下方滚动）、`ui.rs`（`Cmd::task` 异步桥接、`Sub::every` 3s 刷新、人话错误映射、错误分区持久化、busy 防重复、邀请链接自动回填平台地址与归一化、主题切换持久化、托盘状态与窗口显隐）、`types.rs`（`Screen::element_id` 稳定页面 id）、`tests/shell.rs`（`Harness` 驱动的 29 项测试与 23 张无头 PNG：四页、深色、零值/读取失败/服务未启动异常态（主界面与明细页）、错误态（含输入框红框态与条款失败态）、加载态（主界面浅/深、明细、同意页）、最小窗口 680×480、含补充条款的明细、退出确认弹窗，含语义、布局、帧动效、键盘焦点、托盘状态与完整流程断言）。
- `meow-iroh::control`（新）：无监听端口的本地 0700 目录/0600 文件 IPC（`edge-status.json` / `edge-command.json`），专用 OS 线程 1s 轮询 `pause`/`resume`/`stop`，`edge::run` 集成暂停拒流、`wait_stop` 优雅停机与转发字节统计；`meow app` 新增 `iroh-edge-control <status|pause|resume|stop>`。
- 只读钱包令牌：`JoinResponse.wallet_token`（`wlt-<36 hex>`，仅存 SHA-256、每次 join 轮换）；公开路由 `GET /api/v1/billing/wallet/summary` 与 `POST /api/v1/billing/wallet/revoke` 仅凭该 token 访问本人 `provider:<owner>` 汇总与撤销本人 edge 授权，无需 admin token；`EdgeConfigFile` 增 `wallet_token`（旧文件默认空）。
- 阶段 2 交互加固（2026-12-23）：`meow-iroh::service` 承载用户级 edge 服务安装/卸载（CLI 与 GUI 共用），GUI 入网后自动安装并启动服务、失败不误报入网失败并可「启动服务」重试；`RealBridge` 对完整邀请链接忽略表单平台地址避免误判不匹配，暂停/恢复命令等待状态快照确认；「退出并撤销授权」改为确认弹窗（`modal`）并卸载服务；各页面错误按来源分区持久化（钱包失败仅由钱包成功清除），所有提示/错误使用 live 语义并就近内联；内容列居中限宽 720px、三张统计卡片等宽铺满、页脚贴底、输入框铺满左列并具可访问名称。GUI 经 `MEOW_EDGE_BIN`、同目录 `meow` 或 `PATH` 定位后台服务程序。
- 验证：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 与 `meow-billing`/`meow-iroh`/`meow-edge-gui`/`meow-controller`/`meow-app` 测试全部通过。无头 PNG 已确认布局与数值卡片；测试用系统字体可渲染中文，真实窗口仍需确认中文字形与玻璃效果。
- 阶段 2 批次 B 与视觉加固（2026-12-23）：新增公开 `GET /api/v1/billing/join/terms` 返回当前协议/条款版本，同意页实时展示「本次同意将记录的版本」并在查询失败时给出提示；主界面卡片改为「可用积分（主）/ 明日可用（冻结中）/ 今日贡献」，累计获得与账户余额解释移到说明行与明细页；邀请码输入框全宽并配「粘贴」「清空」，平台地址默认折叠；查看明细/退出并撤销授权降权为描边/幽灵按钮（危险实底仅保留在退出确认弹窗，确认按钮用 Lg）；主按钮/同意按钮加宽到 Lg 并把主题强调色推到 `accents.step(10)`、加深 hover/active，次级文案与横幅统一使用 Medium 字重以满足 APCA/WCAG 对比度；移除二维码控件与 `qrcode` 依赖，隐私提示固定页脚、成功/错误提示全部就近内联并带 live 语义；明细页压缩间距使默认 860×700 窗口无需滚动即可看全；无头快照补充加载态、最小窗口与深色明细。顶栏去掉手动「刷新」按钮，改为「更新于 x 秒前」（1s 时钟 `Sub::every` 驱动，每次状态/钱包刷新完成归零，首次结果返回前显示「正在更新…」）。
- UI 精修 P0（2026-12-23）：新增 `design.rs` 集中设计 token（720 居中阅读宽度、4/8/12/16/24 间距、卡片 14 / 控件 10 / 弹窗 20 圆角、39px 指标数字）；`refined_theme` 将浅色页面底改为冷调浅灰、顶栏/卡片纯白配发丝边框，深色用三级表面阶梯并柔化状态横幅底色与描边；主界面新增「运行概览」标题、把运行状态与贡献开关收进顶部卡片、主指标卡改为 39px 等宽数字 + 14px 单位（`rich_text`）且「可用积分」用强调色、主操作行「查看明细 / 退出并撤销授权」左右分置；入网/条款/主界面用零基线 spacer 垂直居中，内容超高或最小窗口时自动折叠从顶部滚动，明细页保持顶部对齐；明细数值启用等宽数字。
- UI 精修 P1（2026-12-23）：卡片降噪为 alpha 发丝边框（浅色 7.5% / 深色 8% 白）配 `ShadowToken::Sm` 极轻阴影与表面明度分层，顶栏/页脚/弹窗边框同步为发丝线；主指标卡改为强调色 4.5%（深色 9%）微染底 + 同色系发丝边，其余卡片保持中性，层级来自明度而非更重的框线。新增 `icons.rs` 统一 16px 线性图标词汇（fenestra 内置 Lucide 子集）与 `design::IconAction` 图标按钮（复用 kit 的变体、尺寸、焦点/按压/加载态）：品牌标记、顶栏主题切换图标按钮、输入框链接前缀与内嵌清空图标（有内容才出现）、粘贴/修改/收起/下一步/同意/返回/查看明细/退出/启动服务/条款外链/隐私页脚的图标均来自同一套 1.5px 观感描边；同意页承诺改用对勾条目，退出弹窗后果改用短横条目，横幅改用语义图标。邀请码错误时对应输入框描红（`invalid`）并在就近横幅说明，编辑即清除；输入框焦点沿用框架 3px 强调色光环。对比度复核：主卡 `accent_text` Lc 73.5（浅）/53.0（深，39px 600 要求 40.1）、次级文字 on 主卡 Lc 81.2/95.2（要求 77.6）均达标；横幅语义图标均为 WCAG ≥4.9:1 的非文本对比度（APCA Lc 48–73，低于 16px 文字 75 门槛，作为颜色冗余的装饰性强化）。新增输入框红框态快照与图标无障碍名称/无效态测试。
- UI 精修 P2 之一（2026-12-23）：骨架屏加载——主界面首次钱包响应前，「可用积分 / 明日可用 / 今日贡献」数值改为 fenestra `skeleton()` 微光占位并保持标签/提示可见，占位行盒与真实 39px 数字一致（`METRIC_LINE_H=59`），说明行以 `TEXT_LINE_H=21` 占位行对齐，数据到达后操作行位移 <1px（测试断言）；加载状态经卡片行单一 live 区域「正在读取积分…」播报，不再逐卡重复；明细页积分与流量数值以及尚未上报的出口/转发量显示右对齐骨架并在行上标注「…：正在读取」；同意页条款版本以保留标题和图标的骨架行呈现，live 标签为「正在获取当前条款版本…」；骨架基于 `neutral_alpha.step(4)`，在 reduced motion 下按框架约定固定为首帧（无头快照确定）。页面切换动效——四个页面主体各自携带稳定 id（`screen-join/consent/main/details`）并以 `enter_from(0.0, 1.0, 0.0, 4.0)` 入场：默认 `MotionDuration::Base`（200ms）+ `EASE_DECELERATE` 的淡入与 4px 上移；同一页面内数据刷新不重放（id 不变），再次进入旧页面会重新入场；reduced motion 下立即到位。新增无头帧测试：开启真实动效后比对 `film` 帧确认入场尚未完成→240ms 稳定、同页更新/刷新无重放、返回重放、reduced motion 各帧一致。
- UI 精修 P2 之二（2026-12-23）：空态与异常态——主界面零值卡片提示改为「还没有可用积分 / 暂无冻结积分 / 今天还没有贡献」，首次读取失败时三卡提示统一为「暂时读取不到」并用破折号占位；说明行在零积分时改为「还没有积分入账。有人通过你的网络转发流量后，积分会出现在这里；新赚积分约一天解冻后可用。」，冻结为 0 时不再输出「+ 冻结中 0 分」且不再提示解冻。钱包读取失败横幅新增「重试读取积分」幽灵按钮（`Msg::Refresh`，后台 3s 轮询保留），主界面与明细页共用。后台服务状态由单行横幅升级为 `state_panel` 状态面板（圆角图标块 + 半粗状态行 + 人话说明 + 恢复按钮）：启动中为强调色（启动请求进行中显示 spinner），未运行/已停止/启动失败为危险色并说明后果；启动失败标题为「后台服务没有启动成功」，`human_service_error` 只返回说明句；明细页在服务未运行/启动中时出口与转发量显示「未运行 / 正在启动」而非破折号。同意页条款获取失败行保留说明与「重新获取」按钮（`Msg::RetryTerms`，重试清除旧错误并回到骨架，加载中或忙碌时忽略重复请求）。剪贴板为空或不可读的粘贴失败不再把邀请码输入框标红（只有字段本身的错误才描红）。对比度复核：状态面板说明文字 on 危险/强调底 WCAG 6.41/6.45（浅）、13.85/12.90（深），标题 15.15/13.85，图标 on 图标块（非文本 ≥3:1）最低 4.25。新增无头快照 `main_empty`、`main_wallet_error`、`main_service_stopped`（浅/深）、`consent_terms_error` 与测试 `empty_and_unreadable_wallet_states_explain_what_is_missing`、`failed_terms_lookup_can_be_retried_in_place`。
- UI 精修 P2 之三（2026-12-23）：空态/异常态收尾——入网页输入框下新增常驻说明「邀请码或完整邀请链接都可以；粘贴完整链接会自动识别平台地址。」（空态即给出两种可用形式，输入时不发生位移）；运行状态行在「已暂停」时就地提示「打开右侧开关即可继续」、在「运行中 · 正在连接」时提示「稍候会自动刷新」（同行内联，不改变卡片高度，正常连接时不出现）；明细页复用同一 `state_panel`，服务未运行/启动中时页首即显示状态与「启动服务」恢复入口（异常态内容超高时沿用页面滚动）；新增快照 `details_stopped` 与测试 `status_hints_explain_paused_and_connecting_states`。此时 `tests/shell.rs` 共 22 项测试、23 张无头 PNG。
- UI 精修 P2 之四（2026-12-23）：微阴影与品牌细节——新增 `brand.rs` 统一产品识别：`tile()` 用强调色阶 `step(8)→step(10)` 的 135° 渐变、22% 顶部高光与 `ShadowToken::Xs` 绘制 28px 品牌标（界面唯一一处渐变，颜色取自与主题一致的色阶而非硬编码色值），`lockup()` 在顶栏排布「标记 + 半粗 MewEdge+ 1px 发丝竖线 + 次级「闲置网络贡献」」；`app_icon(64)` 以 64px 设计网格 + 4×4 超采样程序化生成 RGBA8 圆角渐变底与白色连接节点标记，经 `WindowOptions::with_icon` 设为原生窗口/任务栏图标（不引入 PNG 资源）。微阴影：卡片不再沿用 `ShadowToken::Sm`，改由 `card_shadows()` 生成双层主题着色阴影（接触层 dy1/blur2，环境层 dy5–6/blur14–18 负 spread -3/-4，浅色 alpha 0.05/0.055、深色 0.34/0.24，颜色取自 `shadow_tint()`），深色卡片叠加 4.5% 白顶部内高光；主指标卡经 `accent_shadows()` 在双层阴影上增加一层强调色光晕（浅 0.12 / 深 0.20）并在深色叠 6% 顶高光；`design::card_style` 供 `panel()` 与主界面运行状态卡共用；Primary/Danger/Secondary `IconAction` 增加 `ShadowToken::Xs` 接触微阴影（Ghost 保持无阴影）。同时将运行时主题构造提取为 `design::app_theme(dark)`（强调色实底推到 `accents.step(10)` + `refined_theme`），`Model::theme()` 委托它，无头快照夹具与测试也改用同一入口，使此前用原始 `Theme::from_accent` 渲染的快照与真实窗口的精修配色一致。新增测试 `brand_icon_and_lockup_carry_the_product_mark`（校验图标尺寸/透明圆角/白色标记像素/渐变方向、最小窗口 680×480 下品牌锁定不遮挡主题按钮）与 `cards_and_primary_actions_carry_refined_micro_shadows`（校验双层阴影、深色加深、强调色光晕与 `card_style` 覆盖 token）；`tests/shell.rs` 共 24 项测试、23 张无头 PNG。
- UI 精修 P2 之五（2026-12-23）：实机焦点与动效复核——在 macOS 27.2.1 启动真实 `meow-edge-gui` 并以 `screencapture` 截屏目视：中文标题/正文/占位与页脚隐私行渲染正常、顶栏品牌锁定与「更新于 0 秒前」、输入框占位与按钮层级无异常，stderr 仅有无害的 ICU4X 中文分词回退警告；系统级键盘注入被 macOS 辅助功能权限阻止（`osascript` -10004、CGEvent 触发系统授权弹窗），改用 fenestra `Harness` 无头复核键盘路径并检查焦点态位图。修复与补齐：(1) 顶栏从内容区之前移到树末（`design::TOP_BAR_H=48`，内容区 `pt(TOP_BAR_H)`），Tab 顺序改为页面控件优先、顶栏主题按钮最后；(2) 新增焦点/滚动请求令牌（`join_focus` 初值 1、`logout_focus`、`nav_seq` 与 `next_token`/`Model::show`）：启动即聚焦邀请码输入框（可直接键入，Enter 经 `on_submit(Msg::GoConsent)` 进入同意页），清空邀请码或重新进入入网页时焦点回到输入框（`ClearInvite`/`GoJoin`/`OptOutDone(Ok)` 递增 `join_focus`）；同意页/主界面/明细页标题 `autofocus()`（弹窗打开时让位），初始键盘焦点落在页面标题而非任意按钮；切屏时 `content-scroll.scroll_to(nav_seq, 0.0)` 把滚动位置归零。(3) 自建本地化退出确认弹窗替换 kit `modal()`（其内置关闭按钮硬编码英文 "Close"）：沿用 `Overlay::modal()`（焦点陷阱、Esc 关闭）与玻璃材质，`Semantics::Dialog`，标题 `autofocus()`（Space 不误触按钮），Tab 顺序「再想想」→「确认退出并撤销授权」→本地化「关闭」图标按钮，取消/Esc/确认撤销后经 `logout_focus` 把焦点交还「退出并撤销授权」触发按钮（Space 可再次打开）。新增 4 项测试：`keyboard_focus_starts_in_the_invite_field_and_enters_by_keyboard`（直接键入、Enter、同意页标题 Space 无效→Tab+Space 入网、主界面首 Tab 落开关而非主题按钮、仅发出一次 Pause）、`keyboard_can_open_details_and_return_to_main`（Tab+Enter 进明细、Tab+Enter 返回）、`opt_out_dialog_traps_focus_and_restores_it`（本地化关闭按钮且无英文 "Close"、标题 Space 无效、首 Tab 为「再想想」且取消不撤销、取消/Esc 后 Space 重开、Tab×2 确认发起撤销、回入网页后输入框直接可键入、清空后焦点仍在输入框）、`screen_changes_reset_scroll_to_the_top`（明细滚轮滚动后回主界面偏移归零）。重渲染并目视核对 23 张快照（入网页输入框初始焦点环、主界面、弹窗、深色明细等布局未回归）。`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test -p meow-edge-gui`（28 项 + `prefs` 单测 1 项）通过；`tests/shell.rs` 共 28 项测试、23 张无头 PNG。
- 托盘、窗口玻璃与剪贴板收尾（2026-12-23）：(1) 系统托盘——新增 `tray.rs` + `tray-icon 0.24`（仅 macOS/Windows 目标依赖，Linux 不引入 GTK/libappindicator）；`brand::tray_glyph(32)` 生成透明底单色模板字形（macOS 以 template image 跟随菜单栏明暗，Windows 用 `app_icon` 彩色图标）；`Model::new()` 启用托盘，`App::init` 先注册 `MenuEvent`/`TrayIconEvent` 回调（因不声明 `App::menu()`，与 runner 的 muda 菜单无冲突），首个 150ms tick 的 `Msg::InitTray` 在主线程创建图标（macOS 要求事件循环运行后）；菜单含状态行（尚未入网/正在检查状态…/正在启动服务…/运行中 · 正在贡献/运行中 · 正在连接/已暂停/后台服务已停止/后台服务未运行）、打开主界面、隐藏到托盘（驱动 `App::main_visible`）、暂停贡献/继续贡献（复用 `Msg::TogglePause` 的 busy 防重与命令 ACK）、退出控制台（只退出 GUI，后台服务继续运行），左键单击托盘图标恢复窗口、右键弹出菜单，每次 `update_with` 同步菜单文字/可用状态与 tooltip；实机启动进程存活且无托盘创建错误（仅 ICU 中文分词警告），但屏幕处于锁屏状态，无法实机点击托盘菜单/目视菜单栏图标，交互由无头 `tray_state_mirrors_service_status_and_window_visibility` 与 `tray::tests` 覆盖。(2) 窗口玻璃——`design.rs` 新增 `FOOTER_H=46`、`CHROME_BLUR=18`、`chrome_fill`/`glass_chrome`（`Material::popover()` 染色 + `backdrop_blur(18)` + `Sheen::glass()` + `AdaptiveTint::glass()`）；顶栏与页脚改为半透明磨砂窗框且固定高度，根布局滚动区铺满窗口、内容上下预留 `TOP_BAR_H+PAGE_PAD_Y` / `FOOTER_H+PAGE_PAD_Y`，滚动内容从磨砂顶栏/页脚下方穿过并由 fenestra 0.41 两遍管线实时模糊（vello 窗口 GPU/CPU 玻璃），退出弹窗继续使用独立玻璃层；23 张无头快照已重渲染并目视核对无布局回归。(3) 剪贴板——`clipboard.rs` 改用 `arboard`（与 fenestra 同源）读取系统剪贴板，删除对 `pbpaste`/PowerShell/`wl-paste`/`xclip`/`xsel` 外部命令的依赖；空剪贴板返回 `Ok("")` 以保留「剪贴板里没有文字」文案，其他读取错误才返回失败；临时探针实测读取中文剪贴板文本正确（已恢复原剪贴板）。测试：`tests/shell.rs` 新增托盘状态/显隐测试并扩展品牌测试校验托盘模板字形（透明底、单色 alpha、尺寸），`tray.rs` 新增菜单 id 映射单测；`tests/shell.rs` 共 29 项测试、23 张无头 PNG，lib 单测 2 项（`prefs`、`tray`）。`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test -p meow-edge-gui` 全部通过。
- 未包含：三平台安装包（`.exe`/`.dmg`/`.deb`）、自动更新签名与托盘以外的桌面集成、外部浏览器打开未实机验证；系统托盘仅 macOS/Windows（Linux 构建不引入 GTK，未启用托盘），且因本轮实机处于锁屏状态，真实窗口的玻璃模糊视觉、托盘菜单点击与系统“减弱动态效果”下的窗口表现尚未目视确认；UI 精修 P2 已全部完成（实机键盘注入受 macOS 辅助功能权限限制，改以 `Harness` 无头键盘流程复核）；框架焦点环 `FOCUS_RING`（alpha 0.5）在浅/深页面的对比度约 1.99:1 / 1.88:1、幽灵按钮焦点层约 1.28:1，属 fenestra 主题层，未在本仓库改动。
