# MewEdge 桌面客户端「消费模式」设计规格（方案 B）

- 状态：Implemented（阶段 1 + 阶段 2 系统代理开关；第 11 节三项决策均按建议通过，真机放行待物理验证）
- 日期：2026-12-25
- 适用包：`meow-edge-gui` + `meow-billing` + `meow-controller`
- 上游规格：`docs/specs/account-system-design.md`、`docs/specs/consumption-loop-design.md`

## 1. 目标与范围

### 1.1 目标

在现有「MewEdge 桌面客户端」内增加**轻量消费模式**：用户无需另装 Clash/Mihomo 或手工抄写代理账密，即可在同一个已签名、已入网的客户端里完成「查看可用积分 → 划转额度 → 签发/轮换消费凭证 → 一键连接/断开 → 查看用量」。

### 1.2 方案 B 的边界

**做**：复用现有账号与消费后端接口、受控的 `dev-` → 受限 `acc-` 令牌交换、本地 0600 凭证保存、GUI 消费分区；阶段 2 可选提供系统代理开关（macOS/Windows）。

**不做（阶段 1 明确非目标）**：

- 不做内置规则引擎、GeoIP/域名分流、规则订阅、FakeIP、TUN 或虚拟网卡；
- 不自建代理协议栈，不绕过 `meow` 内核或平台网关；
- 不提供系统代理自动设置（阶段 2 视拍板结果实施，Linux 默认不自动改）；
- 不引入 OTP、邮箱/手机验证码、密码注册或第三方登录；
- 不改账本账户 ID、不迁移 `provider:<owner_id>` / `consumer:<credential_hash>`、不新增积分发放或提现路径。

需要按域名/应用分流的场景，继续导出 `/api/v1/account/connection` 的 Clash/Mihomo 片段给成熟客户端，平台不与之竞争。

## 2. 现状基线与断点

### 2.1 已具备的能力

| 侧 | 现有能力 | 代码位置 |
|---|---|---|
| 桌面 GUI | `Screen::{Join, Consent, Main, Details}`；`Bridge` trait 可注入离线测试；`~/.meow/edge.json`（0700 目录 / 0600 文件）存 `dev-` 设备凭证与 `owner_id`；已有 `issue_pairing_code()`、`fetch_wallet()`、`revoke()` | `crates/meow-edge-gui/src/{types,bridge,ui,views}.rs` |
| 入网 | `POST /api/v1/billing/join` 自动建自然人账号并返回 `device_token: dev-...`；GUI 与 CLI 均已持久到 `edge.json` | `docs/specs/account-system-design.md` §4.1 |
| 凭证 | `POST /api/v1/account/pairing-codes` 接受 `dev-` / `wlt-` / `acc-`；`POST /api/v1/account/pair` 换取完整 `acc-` + `HttpOnly rfr-` | `crates/meow-billing/src/account_api.rs` §`pairing_issuer` |
| 消费 | `GET /api/v1/account/connection`、`GET /api/v1/account/usage?days=`、`POST /api/v1/account/transfers`、凭证签发/轮换/吊销、通知、对账、条款 | `docs/specs/consumption-loop-design.md` §7–§8 |
| 配置 | `billing.consumption.portal_endpoint` / `portal_port`（默认 443）由 `connection` 下发，客户端不硬编码入口 | `crates/meow-controller/src/config.rs` |

### 2.2 当前转化断点

1. `/api/v1/account/*` 全部要求 `Authorization: Bearer acc-...`；GUI 只持 `dev-`，无法直接调用，只能让用户在 GUI 签发 `pair-`、复制到浏览器 `/portal` 配对，再手工抄回入口、端口、`cred_<36hex>` 与只显示一次的 `ps_<32hex>`。
2. `GET /api/v1/account/connection` 按设计**永不明文返回代理密码**（只含 `<proxy_pass>` 占位符）。用户必须当场保存一次明文，忘了就只能轮换。
3. 贡献端与消费端不在同一界面，贡献积分无法直接变成「点一下就连通」的上网体验。

## 3. 设计不变量（不可降的底线）

| 编号 | 不变量 |
|---|---|
| D1 | `dev-` 仍**不能**直接调用 `/api/v1/account/*`；只能通过新增的受控交换接口换发**受限 `acc-`**，且其作用域不能覆盖账号管理、设备管理、会话管理、联系方式、申诉、注销与账号认领。 |
| D2 | 受限 `acc-` 无刷新令牌、无 `rfr-` Cookie、不进入 `GET /api/v1/account/sessions` 的浏览器登录会话列表；15 分钟过期后由 GUI 凭 `dev-` 重新交换。 |
| D3 | 吊销设备凭证（`DELETE /api/v1/account/devices/{device_id}`、用户「退出并撤销授权」、账号注销）必须**立即**使该设备派生的全部受限 `acc-` 失效，不等待令牌到期。 |
| D4 | 明文 `ps_<32hex>` 只出现在一次性的签发/轮换 HTTP 响应与本地 0600 消费状态文件中；不写 `accounts.json`、WAL、审计 `diff`、日志、Prometheus 或剪贴板（除非用户主动点「复制」）。 |
| D5 | `GET /api/v1/account/connection` 的响应契约不变，继续只返回 `<proxy_pass>` 占位符；GUI 不得把占位符当成真实密码写入配置或发起拨号。 |
| D6 | 系统代理开关（阶段 2）默认关闭，且不得覆盖用户已有的代理设置；必须先写 0600 还原快照，退出、断开与崩溃恢复时还原。 |
| D7 | 不承诺出口 IP、不承诺解锁或匿名；文案沿用官网与 `docs/specs/consumption-loop-design.md` §7.2 口径，积分仅限平台内使用、不可转让或兑换现金。 |
| D8 | 浏览器 `/portal` 的完整会话与 GUI 的受限 `acc-` 权限分离：用户可在 `/portal` 单点吊销某条 GUI 派生的设备会话而不影响浏览器登录，反之亦然。 |

## 4. 身份边界：`dev-` → 受限 `acc-` 令牌交换

### 4.1 为什么不直接复用 `pair-` 配对码

`dev-` 今天已经能签发 `pair-` 并在浏览器里换取**完整** `acc-` 会话。若 GUI 静默走这条路径，等于把「只读钱包 + 仅撤销本设备」的设备凭证在用户无感知的情况下提升为「可改联系方式、可撤销其他设备、可注销账号」的全权账号会话，且会在 `/api/v1/account/sessions` 里制造一条用户不认识的登录会话。

因此新增一条**显式、受限、可审计**的交换路径：令牌里带 `device_id` / `edge_id` 与作用域白名单，便于用户/运营区分「本机桌面客户端」与「浏览器登录」，并收紧泄露 `edge.json` 时的爆炸半径。

### 4.2 新增接口

```http
POST /api/v1/account/device-session
Authorization: Bearer dev-<36 hex>
Content-Type: application/json

{}
```

鉴权与语义：

- 仅接受 `dev-` 前缀；`wlt-`（旧钱包令牌）、`acc-`、运营 RBAC 令牌一律 `401 unauthorized`。旧 `wlt-` 设备需先按 `docs/specs/account-system-design.md` §4.3 换发 `dev-`，或继续使用浏览器 `/portal` 配对路径。
- 通过 `resolve_device(&hash_invite_code(raw))` 解析 `account_id` / `owner_id` / `subject_id` / `device_id` / `edge_id`；设备凭证已吊销或账号已注销 → `401 unauthorized`。
- 若账号未接受当前生效条款版本，仍签发 `acc-` 但只授予 `["terms:accept"]` 单一作用域（`DeviceSession.terms_only = true`），响应 `must_accept_terms: true` 与 `terms_version`。这避免「403 无法拿到令牌去同意条款」的死锁；其他接口仍按默认拒绝返回 `403 insufficient_scope`。用户确认后重新调用本接口换取完整受限作用域（见 §4.6）。
- 服务端为 `(account_id, device_id)` 生成新的 `acc-<36 hex>`，替换该设备此前未过期的受限会话（每设备最多 1 条活跃，避免长期运行累积）。
- 不设置 `Set-Cookie`，不生成 `rfr-`。

响应：

```json
{
  "access_token": "acc-<36 hex>",
  "token_type": "Bearer",
  "expires_in_ms": 900000,
  "session_id": "acct_<36 hex>",
  "account_id": "acct_<36 hex>",
  "device_id": "acct_<36 hex>",
  "edge_id": "<64 lowercase hex 或 null>",
  "scope": [
    "account:me:read",
    "connection:read",
    "usage:read",
    "credentials:read",
    "credentials:write",
    "transfers:write",
    "notifications:read",
    "statements:read",
    "announcements:read",
    "terms:accept"
  ]
}
```

### 4.3 数据模型与解析

`AccountState`（`crates/meow-billing/src/account.rs`）新增字段，`#[serde(default)]` 保证旧 `accounts.json` 向前兼容，并纳入 `canonicalize()`：

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSession {
    pub session_id: String,
    pub account_id: String,
    pub device_id: String,
    pub edge_id: Option<String>,     // 与 DeviceCredential.edge_id 一致
    pub access_token_hash: String,   // SHA-256，仅存摘要
    pub created_ts_ms: u64,
    pub expires_ts_ms: u64,
    pub revoked_ts_ms: Option<u64>,
}
```

- 新增 `AccountState.device_sessions: Vec<DeviceSession>`，与 `sessions: Vec<RefreshSession>` 分开存储：`GET /api/v1/account/sessions` 继续只列浏览器登录会话，不暴露桌面客户端内部会话；`canonicalize()` 按 `session_id` 排序保证确定性持久化。
- `AccountScope` 增 `session_kind: SessionKind`（`Pairing { session_id }` / `DeviceExchange { session_id, device_id }`）与 `allowed_scopes: Option<&'static [&'static str]>`（`None` 表示全权）。
- `resolve_access` 先查 `sessions`（浏览器会话），再查 `device_sessions`（受限会话）；两者都校验 `revoked_ts_ms.is_none()`、`ts_ms < access_expires_ts_ms`、账号存在且未注销、条款门禁由调用方决定。
- `require_account` 增作用域参数（或提供 `require_account_scope(headers, state, require_terms, scope)`）：传入 `scope` 时，若 `AccountScope` 为 `DeviceExchange` 且 `allowed_scopes` 不含该 scope，返回 `403 insufficient_scope`。**默认拒绝，白名单之外的既有接口自动受限**，避免新增账号接口时漏配。

### 4.4 作用域白名单

| 接口 | 受限 `acc-` | 说明 |
|---|---|---|
| `GET /api/v1/account/me` | 允许（`account:me:read`） | 客户端展示当前条款状态与账号标识 |
| `GET /api/v1/account/connection` | 允许（`connection:read`） | 获取入口、端口、凭证列表与 Clash 模板 |
| `GET /api/v1/account/usage?days=` | 允许（`usage:read`） | 按 UTC 日展示消费积分与计费字节 |
| `GET /api/v1/account/notifications` 及已读 | 允许（`notifications:read`） | 接收 `credential_rotated` / `credential_revoked` 通知 |
| `GET /api/v1/account/statements` | 允许（`statements:read`） | 只读对账 |
| `GET /api/v1/account/announcements` | 允许（`announcements:read`） | 公告与生效条款版本 |
| `GET` / `POST /api/v1/account/credentials` | 允许（`credentials:read` / `credentials:write`） | 签发/查看消费凭证；一次性密码仅此响应返回 |
| `POST .../credentials/{hash}/rotate`、`DELETE .../credentials/{hash}` | 允许（`credentials:write`） | 轮换与吊销，联动授权同步 |
| `POST /api/v1/account/transfers` | 允许（`transfers:write`） | 贡献积分 → 消费额度划转 |
| `POST /api/v1/account/terms/accept` | 允许（`terms:accept`） | 仅限应用内条款重确认，需用户显式点击 |
| `GET /api/v1/account/wallet` | 允许（`account:me:read`） | 便于 GUI 展示 `available`（划转前余额） |
| `sessions` / `devices`、`contacts`、`claim`、`appeals`、`close`、`invites`、`notifications/preferences`、`statements/dispute` | **拒绝** | 统一 `403 insufficient_scope`，引导用户在 `/portal` 处理 |

### 4.5 生命周期与撤销联动

1. 有效期复用 `ACCESS_TOKEN_TTL_MS`（15 分钟）；GUI 在后台任务发起请求前检查本地 `expires_at`，过期或有 401 时自动凭 `dev-` 重新交换最多 1 次，再失败则展示错误，不缓存明文令牌到磁盘。
2. 设备凭证吊销路径（账号侧 `delete_device`、钱包侧 `post_wallet_revoke`、账号注销 `post_close`、运营侧 `DELETE /api/v1/billing/user-accounts/{account_id}/devices/{device_id}`）在同一 `accounts.update()` 内对该 `device_id` 的 `device_sessions` 写 `revoked_ts_ms`，保证即时失效且不依赖网关轮询周期。
3. `POST /api/v1/account/device-session` 重新交换时，将该设备旧 `device_sessions` 标记撤销并写审计 `billing.account.device_session.issue`，`diff` 仅含 `account_id`、`device_id`、`session_id`，**不含令牌摘要或明文**。
4. `consumption.enabled == false` 时，`device-session` 返回 `503 consumption_disabled`，GUI 消费入口置灰并提示「当前节点暂未开放消费」。

### 4.6 条款门禁

- 入网时已记录当前条款版本；条款升级后 `must_accept_terms: true`。
- `device-session` 返回 `terms:accept` 单一作用域令牌；GUI 展示应用内条款摘要与版本，用户显式点击同意后调用 `POST /api/v1/account/terms/accept`（该令牌允许的唯一写操作），再重新交换取得完整受限作用域。
- 不绕过平台条款流程，也不在 GUI 内私自缓存「已同意」状态；条款版本以服务端为准。

## 5. 本地凭证存储与明文生命周期

新增 `~/.meow/consumer-state.json`（0700 目录 / 0600 文件，沿用 `meow_iroh::save_edge_config_file` 的 `.tmp` + fsync + 原子 rename 模式）：

```json
{
  "version": 1,
  "account_id": "acct_<36 hex>",
  "credential_hash": "cred_<36 hex>",
  "proxy_user": "cred_<36 hex>",
  "proxy_pass": "ps_<32 hex>",
  "endpoint": "edge.miaonode.example",
  "port": 443,
  "issued_ts_ms": 1766600000000,
  "system_proxy_enabled": false
}
```

规则：

- 明文 `proxy_pass` 仅存于该文件（与 `edge.json` 存 `dev-` 同一信任级别），**不写日志、不进错误弹窗、不进崩溃转储**；API 出错时只输出 HTTP 状态码与服务端错误码。
- 签发/轮换响应拿到 `proxy_pass` 后，先原子落盘、再更新内存状态；`proxy_pass` 全程不进入 `Model` 的可序列化调试视图，不实现 `Debug` 打印。
- 轮换或吊销成功后立即用新密码覆盖/删除旧文件，并在同一操作里推送/刷新站内通知；远端网关授权同步最迟一个 `MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS` 周期收敛，进程内网关立即生效。
- 用户点「复制 Clash 配置」时仅在本次点击内组装含密码的片段写入剪贴板；不提供「查看密码」明文常驻展示。
- 「退出并撤销授权」或「清除本地消费凭证」时删除 `consumer-state.json`（若阶段 2 已开启系统代理，先还原代理再删文件）。
- 阶段 2 加固选项：改存 macOS Keychain / Windows DPAPI / Linux Secret Service，0600 JSON 作为不可用时的降级；不改变本规格的接口与 UI 契约。

## 6. GUI 消费模式（阶段 1）

### 6.1 界面结构

在 `Screen` 枚举新增 `Connect`，与现有贡献端并列：

- 顶栏/托盘增加「贡献 / 连接」模式切换；`Screen::Connect` 不显示或改动贡献端「启动服务 / 暂停 / 退出并撤销授权」控件。
- 面板分区（自上而下）：
  1. **状态卡**：是否已签发消费凭证、当前 `available_points`、连接状态（未连接 / 已就绪 / 系统代理已开启[阶段 2] / 额度不足 / 凭证已吊销）。
  2. **额度与划转**：可用贡献积分（来自 `wallet/summary.available`）、划转金额输入、目标凭证、划转按钮；划转使用服务端幂等键 `gui:<device_id>:<uuid>`，重复点击不重复扣款。
  3. **消费凭证**：凭证列表（`proxy_user`、标签、`can_dial`、`available_points`）、「签发凭证」「轮换密码」「吊销凭证」；签发/轮换成功后一次性弹窗提示「新密码已安全保存到本机」，不显示明文。
  4. **连接配置**：入口 `endpoint:port`、一键复制 Clash/Mihomo 片段（含刚保存到本地的 `proxy_pass`）、「打开网页门户 /portal」链接（用于会话管理、争议申诉、联系方式等受限范围外操作）。
  5. **用量与通知**：近 7 天按 UTC 日消费积分与计费字节、最新站内通知（含凭证轮换/吊销提醒）。
- 文案遵守 D7：不写「匿名」「解锁」「保证出口 IP」「积分可提现」等表述。

### 6.2 `Bridge` trait 扩展

在 `crates/meow-edge-gui/src/bridge.rs` 增方法（保留 `Bridge: Send + Sync` 与离线 mock 可注入性）：

```rust
fn exchange_device_session(&self, cfg: &LocalConfig) -> Result<DeviceSessionView, String>;
fn get_connection(&self, token: &str, cfg: &LocalConfig) -> Result<ConnectionView, String>;
fn get_usage(&self, token: &str, cfg: &LocalConfig, days: u32) -> Result<UsageView, String>;
fn get_wallet(&self, token: &str, cfg: &LocalConfig) -> Result<WalletInfo, String>;
fn transfer(&self, token: &str, cfg: &LocalConfig, credential_hash: &str, amount: i64) -> Result<(), String>;
fn issue_credential(&self, token: &str, cfg: &LocalConfig, label: &str) -> Result<IssuedCredential, String>;
fn rotate_credential(&self, token: &str, cfg: &LocalConfig, credential_hash: &str) -> Result<IssuedCredential, String>;
fn revoke_credential(&self, token: &str, cfg: &LocalConfig, credential_hash: &str) -> Result<(), String>;
fn load_consumer_state(&self) -> Option<ConsumerState>;
fn save_consumer_state(&self, state: &ConsumerState) -> Result<(), String>;
fn clear_consumer_state(&self) -> Result<(), String>;
```

- 所有网络调用在 `Cmd::task` 工作线程执行，不在 UI 线程；`RealBridge` 复用 `http_client()` 与 `cfg.controller_url`。
- 访问令牌在内存 `Model` 中按 `expires_ts_ms` 管理，不写入 `prefs.rs` 或 `edge.json`。
- `tests/shell.rs` 与新增的离线消费模式测试用 `MockBridge` 覆盖「未条款确认 → 确认 → 交换 → 划转 → 签发 → 复制 → 轮换 → 吊销 → 撤销设备」全链路，不依赖真实网络。

### 6.3 关键交互状态机

```
[未入网] --join--> [贡献模式] --切换--> [消费模式]
                                            |
                     terms_required -------> [应用内条款确认] --accept--> 重新交换
                                            |
                     device-session -------> [已就绪]
                                            |
         available 不足 / 无凭证 ----------> [划转 + 签发凭证] --一次性落盘--> [已就绪]
                                            |
                    轮换 / 吊销 ------------> [更新本地 0600 状态] --> [已就绪 / 凭证失效]
                                            |
                  设备凭证被撤销 -----------> [消费模式锁定，提示在 /portal 重新配对]
```

## 7. 阶段 2：系统代理开关（已实施）

决策 1 已放行，先 macOS / Windows，Linux 默认不自动改系统代理。

### 7.1 行为契约

- **默认关闭**；用户点击「开启系统代理」前展示明确说明：将修改本机 HTTP/HTTPS 代理设置、不会影响其他设备、可随时一键还原，并需用户点击「确认开启」二次确认。
- **前置检查**：确保已有 `proxy_pass` 落盘与 `available_points > 0`；检查当前系统代理设置，若已被其他软件占用则**拒绝覆盖**并提示冲突，除非用户先自行关闭对方。
- **本地回环转发器**：系统代理设置本身在 Windows 不能携带账密、在 macOS 会把明文密码写入系统网络配置。因此客户端在 `127.0.0.1:<ephemeral port>` 启动轻量 HTTP 代理转发器，自动注入 `Proxy-Authorization: Basic <base64(proxy_user:proxy_pass)>` 并剥离客户端伪造的同名请求头，再转发至 `billing.consumption.portal_endpoint:portal_port`。系统代理只指向该回环端口，**明文密码不进入系统设置、不进日志**；密码轮换时只更新转发器内存凭据，不中断系统代理。
- **还原快照**：修改前先写 `~/.meow/proxy-restore.json`（0600），记录原 `enabled` / `host` / `port` / `bypass`、本机回环 `local_host` / `local_port`、写入时间与进程 PID。还原前先比对当前系统代理：仍指向本机回环才写回原值；已被其他软件接管则只清理快照、不覆盖对方设置。
- **启动时崩溃恢复**：若上次快照存在，说明上次可能异常退出，`Model::bootstrap()` 先按快照还原，并在连接模式显示「已自动还原系统代理设置」提示。
- **还原时机**：用户点「断开」、切换回贡献模式、点「退出并撤销授权」、窗口关闭（`Drop for Model`）、托盘「退出控制台」、进程收到 SIGINT/SIGTERM（`ctrlc` 钩子）、检测到消费凭证被吊销或 `401 unauthorized` / `403 insufficient_scope` 时，自动还原快照并停止本机转发器。
- **不申请管理员权限、不改路由器、不装 TUN/虚拟网卡**；若平台要求提权（如部分 macOS `networksetup` 场景），返回系统原生授权说明，拒绝则保持未开启并给出手动代理配置指引。

### 7.2 平台落点

| 平台 | 写入方式 | 特殊约束 |
|---|---|---|
| macOS | `networksetup -setwebproxy` / `-setsecurewebproxy` 作用于当前活动网络服务，指向本机回环；同样命令还原 | 活动服务识别、Wi-Fi/有线切换、可能触发系统授权；需 UP-01 真机验证 |
| Windows | `HKCU\...\Internet Settings` 的 `ProxyEnable` / `ProxyServer` + `InternetSetOptionW` 通知，指向本机回环 | 仅当前用户，不改 HKLM；保留原 `ProxyOverride`；需真机验证 |
| Linux | 默认**不自动写入**；提供 GNOME/KDE 手动指引与 Clash 片段导出 | 桌面环境碎片化，避免做不可靠的全局猜测 |

## 8. 安全、隐私与合规

| 风险 | 缓解 |
|---|---|
| `edge.json` 泄露导致设备凭证被滥用 | 受限 `acc-` 白名单（D1）、无刷新令牌（D2）、15 分钟过期、设备撤销即时失效（D3）、审计留痕 |
| 明文代理密码泄露 | 仅签发/轮换响应与 0600 本地文件（D4）、`connection` 永不明文（D5）、不进日志/审计/剪贴板（除非主动复制） |
| 系统代理被意外覆盖或退出后遗留 | 默认关闭、冲突检测、0600 还原快照、异常退出恢复（D6） |
| 条款升级未重新确认 | `device-session` 与写接口 `403 terms_required`，应用内显式确认 |
| 用户误解为匿名/解锁服务 | 文案口径统一（D7），沿用官网与 `consumption-loop-design.md` §7.2 |
| 凭据与账号体系割裂 | 浏览器会话与设备派生会话分表存储，单点吊销互不干扰（D8） |

审计新动作：`billing.account.device_session.issue`、`billing.account.device_session.revoke`（随设备撤销），`diff` 只含 `account_id`、`device_id`、`session_id`、`result`，**严禁含令牌、密码或原始 IP**。

## 9. 配置与部署依赖

- 无新增配置项；消费入口地址与端口继续由 `billing.consumption.portal_endpoint` / `portal_port` 经 `GET /api/v1/account/connection` 下发。
- 生产环境须先完成 `deploy/controller/production.json.example` 的正式域名替换与 `MEOW_RELEASE_SIGNING_KEY` 配置（P2-3），GUI 则通过已有 Ed25519 内置公钥验签（P2-1）保证是官方包。
- 现有 `billing.accounts_file`（默认 `wal_dir/accounts.json`）的 0700/0600 与原子持久化策略覆盖新增 `device_sessions` 字段，无需额外备份脚本改动（复用 P2-2 `backup-state.sh`）。

## 10. 验收场景与测试矩阵

### 10.1 端到端验收场景

| 编号 | 场景 | 预期 |
|---|---|---|
| S1 | 新用户入网 → 切换消费模式 → 应用内确认条款 → 交换受限 `acc-` | 成功进入消费模式；`/api/v1/account/sessions` 不出现桌面会话 |
| S2 | 划转贡献积分到消费凭证 → 签发凭证 → 本地 0600 落盘 | `available_points` 增加；响应含一次性 `proxy_pass`；文件权限 0600，日志无明文 |
| S3 | 用本地 `proxy_user`/`proxy_pass` 通过 HTTP 代理访问 `https://www.gstatic.com/generate_204` | 204；网关入站鉴权通过、计费产生 `Capture` 分录 |
| S4 | 轮换密码 | 旧密码立即被拒、新密码可用；仅一次响应含新明文；`credential_rotated` 通知到达 |
| S5 | 吊销凭证 | 网关立即拒绝；账本历史保留；本地状态清除 |
| S6 | 设备凭证被撤销（GUI「退出并撤销授权」或 `/portal` 单点吊销） | 派生 `acc-` 立即 `401`；GUI 消费模式锁定；阶段 2 若开启系统代理则先还原 |
| S7 | 受限 `acc-` 尝试调用 `DELETE /api/v1/account/sessions/{id}` 或 `POST /api/v1/account/close` | `403 insufficient_scope` |
| S8 | 条款升级后再次打开消费模式 | `device-session` 返回 `must_accept_terms: true` 与 `terms:accept` 单一作用域 → 应用内确认 → 重新交换恢复；未确认前其他接口全被拒 |
| S9 | 阶段 2：开启系统代理 → 异常退出 → 重启 | 自动按快照还原，不残留系统代理设置 |
| S10 | 阶段 2：已有第三方系统代理时点「开启」 | 拒绝覆盖并提示冲突，原代理不变 |
| S11 | 阶段 2：二次确认后开启系统代理 | 系统代理指向 `127.0.0.1:<临时端口>`；转发器自动注入 Basic 认证；系统设置和日志中无明文密码 |
| S12 | 阶段 2：轮换密码 / 吊销凭证 / 切回贡献模式 / 退出撤销授权 | 轮换只更新内存凭据不断开；吊销、切模式与退出撤销均自动还原系统代理并清理快照 |

### 10.2 自动化测试

- `crates/meow-billing/tests/account_api.rs`：新增 S1/S2/S4/S5/S6/S7/S8 的 Rust 集成测试，覆盖作用域白名单、设备撤销联动、条款门禁、审计无明文。
- `crates/meow-edge-gui/src/local_proxy.rs`：请求头改写、剥离伪造认证头、Basic 注入、真实 loopback→上游转发、Debug 脱敏。
- `crates/meow-edge-gui/src/system_proxy.rs`：冲突检测、0600 快照往返、还原动作区分（本机/原值/他人接管）、提示文案无凭据。
- `crates/meow-edge-gui/tests/shell.rs`：`FakeBridge` 离线覆盖 S9–S12 的二次确认、取消、开启、冲突拒绝、崩溃恢复、轮换不断开、吊销/切模式/退出撤销自动还原与托盘状态。
- 真机验证（UP-01~04 增补 macOS / Windows 的 S3、S9、S10、S11 与系统权限提示）：执行口径见 `docs/runbooks/g1-consumer-gate.md`，结果按 `docs/runbooks/g1-consumer-gate-results-template.md` 脱敏留档。

## 11. 实施分期与待拍板决策

| 决策 | 选项与建议 |
|---|---|
| 1. 是否允许客户端修改系统代理设置 | **已放行**，默认关闭 + 二次确认 + 冲突检测 + 0600 还原快照 + 本地回环认证转发 |
| 2. 贡献端与消费端同包共存，还是拆两个官方客户端 | **已定同包共存**（复用已签名分发与设备凭证，零新增信任成本） |
| 3. 是否启用 `dev-` → 受限 `acc-` 令牌交换 | **已启用**，按 §4 白名单与分表存储实现，避免静默提权到全权会话 |

分期：

- **阶段 1（已实施）**：§4 受限令牌交换 + §5 本地 0600 凭证 + §6 GUI 消费分区 + §10 自动化测试；不碰系统代理。
- **阶段 2（系统代理开关已实施）**：§7 macOS/Windows 系统代理开关、本地回环认证转发、崩溃退出还原与托盘指示；真机验证（UP-01~04）与可选 OS Keychain 加固待物理放行。
- **阶段 3（设计已定稿，待放行）**：`docs/specs/desktop-consumer-mode-phase3-design.md` 给出取舍分析与实施边界——做「轻量路由范围（OS bypass + 可选自定义直连后缀）+ 系统代理体验收口」，不做 TUN、不拆包、不做通用规则引擎；以阶段 2 真机验收 S3/S9/S10/S11 与 UP-01~04 为前置闸门。

## 12. 与其他规格的关系

- 身份与令牌：`docs/specs/account-system-design.md` §3.2 凭证分层新增「受限设备派生 `acc-`」一行；§4.2 的 `pair-` 浏览器配对流程保持不变。
- 消费闭环：`docs/specs/consumption-loop-design.md` §7–§9 的所有接口契约、双摘要与 fail-closed 口径不变；本规格只新增一个客户端侧令牌入口与 GUI 接线。
- 上线清单：`docs/specs/launch-readiness-checklist.md` 的平台化生产放行项不包含本功能；若决定实施，应作为独立产品迭代追加验收项。
