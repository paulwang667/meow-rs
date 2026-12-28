# Spec: 统一账号体系设计（设备凭证 + 一键配对码）

Status: Accepted — 阶段 A、B、C、D 已实施（2026-12-24）
Scope: 为 MewEdge 平台引入**入网即自动建立**的自然人账号，以 `dev-` 设备凭证与一次性 `pair-` 配对码完成跨机/换机登录，**普通用户不使用 OTP、邮箱验证码、密码或注册流程**；把现有 `wlt-` 只读钱包令牌降级为遗留设备凭证，兼容旧 `~/.meow/edge.json`，并为 `/portal` 解冻与跨机查账、申诉提供身份基座。
依赖：`docs/specs/edge-onboarding-plan.md`（P3「一个账号、一个钱包、双重身份」模型）、`docs/runbooks/billing.md`（贡献者门户冻结决策）、`platform-site/terms.html`（条款与隐私口径）。
后续：消费侧闭环（消费凭证接入网关鉴权、贡献分→消费额度划转、连接配置签发）见 `docs/specs/consumption-loop-design.md`。

> **口径变更（2026-12-24）**：原 Proposed 方案采用「邮箱/手机号 + OTP」登录。用户反馈「普通用户一般不知道怎么用，建议不要对普通用户使用 OTP」，故选定「设备凭证 + 一键配对码」：入网自动建账号并下发 `dev-`，已授权设备签发 10 分钟有效的一次性 `pair-` 码，新设备/浏览器用配对码换取 `acc-` 会话。联系方式仅作可选通知与人工申诉核验线索，**不作为登录因子**；控制面不再需要 SMTP/短信发送方与 OTP webhook。下述 5 项默认口径中第 1 项按此更新，其余 4 项保持不变。

## 1. 为什么要做

当前端上入网做到「粘贴邀请码 → 同意条款 → 后台服务常驻」，但身份凭证只有一把：加入时下发、保存在本机 `~/.meow/edge.json` 的 `wlt-<36 hex>`。它同时承担了「身份」「设备归属」「读取权限」三个角色，带来四个具体问题：

1. **换机/重装即失联**：令牌只在本机，贡献者门户 `/portal` 无法跨机查账（这也是 2026-12-24 冻结门户的直接原因）。
2. **令牌轮换破坏长期绑定**：`complete_join` 每次 join 都会轮换 `wallet_token`（包含幂等重入），旧令牌立刻失效；用户无法用「一个登录身份」管理多台设备。
3. **没有找回与申诉**：忘记/丢失本机令牌、设备被盗、合规资格被判不合格时，只能通过发放邀请码的线下渠道找运营。
4. **消费侧缺入口**：P3 模型中同一自然人可同时是贡献者与消费者（`consumer:<credential_hash>` / `provider:<owner_id>`），但消费凭证仍由平台签发，没有自助登录入口。

本方案的目标不是重做计费，而是**在不动账本与身份图谱不变量的前提下，补一层自然人账号与凭证分层**，并且不增加普通用户的登录认知负担。

## 2. 不变量（不可降的底线）

| 编号 | 不变量 |
|---|---|
| A1 | 账本账户 ID 不变：`provider:<owner_id>`、`consumer:<credential_hash>` 与双分录 `Ledger` 不迁移、不重写。 |
| A2 | 身份图谱 `IdentityGraph` 仍只存不透明标识（`owner`/`edge`/`credential`/`credential_group`/`device`/`egress_ip`），**不存邮箱、手机号、姓名、IP 明文**；`subject_id` 冲突仍 fail-closed。 |
| A3 | 自交易不计分（`same_subject` → `release_for_risk`，原因 `risk:same_subject`）继续生效；账号合并不得绕过该检查。 |
| A4 | 积分仅限平台内使用、不可转让、不可兑换现金；账号体系不引入钱包提现或积分交易。 |
| A5 | 邀请码入网路径保持可用：未注册账号仍可用 `inv-...` 一步入网，账号绑定对存量用户可选。 |
| A6 | 运营 RBAC 令牌（`viewer`/`operator`/`admin`）与用户账号令牌完全隔离，运营令牌调用用户钱包接口仍返回 401。 |
| A7 | 明文配对码、访问令牌、设备令牌、刷新令牌不落日志、不进审计 `diff`、不进 Prometheus；磁盘仅存 SHA-256 摘要，联系方式仅存带服务端密钥的 HMAC-SHA256 摘要与掩码。 |
| A8 | 普通用户无 OTP、无密码、无注册表单；联系方式不是登录因子，仅用于通知与人工申诉核验。 |

## 3. 身份模型

### 3.1 对象关系

```
自然人 (Natural Person)
  └── UserAccount  account_id = acct_<36 hex>   ← POST /api/v1/billing/join 自动建立
        ├── subject_id  subj:<owner_id>          ← 身份图谱主体（不透明）
        ├── owner_id    acct_<36 hex>（新账号）或运营指定的旧 owner_id
        ├── Contacts    email / sms（可选通知/申诉线索，仅 HMAC 摘要 + 掩码）
        ├── Terms      平台用户协议/隐私政策版本与接受时间
        ├── RefreshSession  多端浏览器会话（可逐个撤销）
        ├── DeviceCredential  dev-<36 hex>       ← 每台边缘一把，仅只读本人钱包 + 撤销本设备
        │     └── edge_id（64 lowercase hex）
        ├── PairingCode  pair-<36 hex>           ← 一次性、10 min、最多 5 个活跃；仅存 SHA-256
        └── ConsumerCredential  cred_<36 hex>    ← 自助签发/绑定的不可逆消费凭证，绑定 subject_id
```

- **新账号**：`owner_id = account_id`，`subject_id` 沿用 `complete_join` 的 `subj:<owner_id>`。因此 `provider:<owner_id>` 天然与账号一一对应，且 `owner_id` 仍满足 `validate_owner_id`（1..=128、无空白）。
- **存量贡献者**：`inv-...` 邀请时由运营任意指定了 `owner_id` / `subject_id`。认领（claim）时**保留原有 `owner_id` 与 `subject_id` 不变**，只在 `AccountStore` 中标记 `claimed_from_wallet_hash`，因此对账、历史流水、自交易关系零改动。
- **一个账号、多设备**：`ownership.list()` 按 `edge_id` 存归属，`get_wallet_edges()` 与 `get_wallet_entries()` 已按 `scope.owner_id` 过滤/聚合，无需改账本即可支持同一 owner 下多台边缘；`IdentityGraph` 中每台边缘各自有 `edge:<endpoint_id> → subject_id` 链接。
- **消费者身份**：消费凭证 `credential_hash` 仍由平台签发，但新增「账号 ↔ 消费凭证」绑定（在账号库记录 `credential_hash` 并调用 `risk.link(subject_id, "credential", credential_hash, ...)`），让已配对用户可在统一视图看到自己的消费侧记录，且 `same_subject` 自动覆盖自交易。

### 3.2 凭证分层

| 凭证 | 前缀 | 持有者 | 作用域 | 生命周期 |
|---|---|---|---|---|
| 设备凭证 | `dev-` | 桌面 GUI / 后台服务（`edge.json`） | 只读本人 `owner_id` 钱包摘要/设备/流水；签发 `pair-`；**仅可撤销本设备归属** | 长期，解绑/撤销授权即失效 |
| 一键配对码 | `pair-` | 已授权设备展示给新设备/浏览器 | 仅可在 `/api/v1/account/pair` 换取一次 `acc-` 会话 | 10 min，一次性，同账号最多 5 个活跃；仅存 SHA-256 |
| 账号访问令牌 | `acc-` | 浏览器 `/portal`、未来的用户门户 | 对应 `account_id` 的只读钱包、设备/联系方式/申诉管理 | 15 min，刷新换取 |
| 刷新令牌 | `rfr-`（Cookie 内） | 浏览器 | 仅能换发 `acc-` | 30 天，轮换、可撤销；`HttpOnly; Secure; SameSite=Strict` |
| 旧钱包令牌 | `wlt-` | 存量 `edge.json` / `/portal` | 与当前 `wallet_scope_from_headers` 完全一致，亦可签发 `pair-` | 邀请码撤销即失效；认领后作为遗留设备凭证继续可用直到轮换 |
| 出口上报令牌 | `rpt-` | 边缘后台服务 | 仅 `POST .../ingest/edges/{edge_id}/egress` | 每次 join 轮换（不变） |
| 运营令牌 | 既有 RBAC Bearer | `/console`、`/gateway`、运维 | 运营 API | 不变 |

**`wlt-` 降级的兼容策略（关键）**：

1. 既有 `Invite.wallet_token_hash` 与 `InviteStore::wallet_scope()` **保留不动**，`wallet_scope_from_headers()` 对 `wlt-` 的解析逻辑完全不变；旧 `edge.json`、旧 GUI、旧 `/portal` 登录方式零破坏。
2. 新增 `dev-` 设备凭证解析：按摘要查 `DeviceCredential`，返回 `WalletScope { owner_id, subject_id }` 并附带 `device_id` / `edge_id`；`post_wallet_revoke` 对 `dev-` 额外校验 `body.edge_id == device.edge_id`，防止一台设备撤销同账号下其他设备。
3. 账号访问令牌 `acc-` 解析：按摘要查 `RefreshSession` 归属的 `account_id`，取 `owner_id`/`subject_id`；允许撤销本人 owner 名下任意 edge（与账号管理权限一致）。
4. 三类令牌在同一 `wallet_auth_from_headers()` 中按前缀分派，确保运营 RBAC 令牌继续 401。
5. 新账号边缘入网时，`complete_join` 在返回 `report_token` 的同时返回 `device_token: dev-...` 与 `account_id`，`EdgeConfigFile` 增 `#[serde(default)] device_token: String`：GUI 优先用 `device_token`，为空则回退 `wallet_token`。**`wallet_token` 字段与轮换行为保留**，避免旧客户端解析失败。

## 4. 入网、配对、认领与找回

### 4.1 入网自动建立账号（无注册）

`POST /api/v1/billing/join` 在 `complete_join` 提交后，于同一 `AccountStore` 原子事务内：

1. `ensure_account_for_owner(response.owner_id, response.subject_id, ts)`：已存在则复用，不存在则新建 `UserAccount` 并记录当前平台条款版本；若该 owner 已注销则 fail-closed，防止旧 `wlt-` 复活已注销账号。
2. 生成 `dev-<36 hex>` 设备凭证，绑定 `account_id`、`owner_id`、`response.edge_id`，按 SHA-256 存摘要。
3. 响应增 `device_token` 与 `account_id`；写入失败仅告警，不影响已提交的 join 结果。

### 4.2 一键配对码（跨机 / 换机）

1. 已授权设备（持 `dev-`、旧 `wlt-` 或 `acc-`）调用 `POST /api/v1/account/pairing-codes`，服务端生成 `pair-<36 hex>`，10 min 有效、一次性、同账号最多 5 个活跃；只存 SHA-256，明文只返回一次。
2. 新设备或浏览器输入配对码，调用 `POST /api/v1/account/pair`，换取 `acc-` 访问令牌 + `HttpOnly` 刷新 Cookie；配对码立即消费（复用/过期/注销后一律 401 `invalid_pairing_code`，不区分原因）。
3. 15 min 访问令牌过期后由 `POST /api/v1/account/refresh` 轮换续期；`POST /api/v1/account/logout` 撤销当前会话并清 Cookie；`GET /api/v1/account/sessions` 查看本账号的全部登录会话（标记当前会话、不返回令牌摘要），`DELETE /api/v1/account/sessions/{session_id}` 单点吊销任意一条会话——吊销后其 `acc-` 访问令牌立即失效（不再等到 15 min 到期）、`rfr-` 无法刷新，吊销当前会话时同时清除刷新 Cookie，不影响其他会话与设备凭证；`/api/v1/account/close` 撤销所有会话、设备凭证与配对码并清除联系方式。
4. 条款：join 自动建账号时记录当前平台用户协议/隐私政策版本；若条款升级，`GET /api/v1/account/me` 返回 `must_accept_terms: true`，写操作（除注销/退出）被 `403 terms_required` 拦截，直至调用 `POST /api/v1/account/terms/accept`。**这与边缘协议 `residential-edge-v1` 及 `EdgeAuthenticityStore.policy().terms_version` 是不同维度，互不覆盖。**

### 4.3 存量贡献者认领（claim）

已配对账号凭当前 `edge.json` 中的 `wlt-` 令牌把旧 `owner_id` 认领到账号：

1. 通过 `GET/POST /api/v1/account/pairing-codes` + `POST /api/v1/account/pair` 取得 `acc-` 会话。
2. 提交 `POST /api/v1/account/claim { wallet_token }`。
3. 服务端解析 `InviteStore::wallet_scope(&hash(wallet_token))` 得到 `(legacy_owner_id, legacy_subject_id)`，并检查 `account.owner_id == legacy_owner_id`、无其他账号已认领该 owner/subject；冲突 → `409 owner_claim_conflict`，转人工申诉。
4. 原子写入 `account.subject_id` 与 `claimed_from_wallet_hash`；账本与身份图谱不写任何新记录。
5. 认领后用户可继续用旧 `wlt-`，也可在「设备凭证」页逐个换发 `dev-`。

> **顺序陷阱**：`complete_join` 每次 join 都会轮换 `wallet_token`。因此必须**先认领、再换发设备凭证**；不允许在旧令牌已轮换后凭旧令牌认领。若发生令牌丢失，走人工申诉（见 4.4）。

### 4.4 找回与申诉

| 场景 | 自助路径 | 兜底路径 |
|---|---|---|
| 换机/重装，旧 `edge.json` 丢失 | 在旧设备/已登录浏览器签发 `pair-` 配对码，在新设备配对后查流水与设备；需要新边缘时由运营签发新 `inv-` | 运营核验联系方式后重置设备列表 |
| 旧设备离线且无其他已授权设备 | 人工申诉 + 设备持有证明（旧 `wlt-` 或 edge 私钥签名挑战）+ 运营审核 | 运营按申诉与设备证明裁定，不自动合并账号 |
| 设备被盗 / 异常归属 | 账号内撤销对应设备凭证与 edge 归属 | 运营冻结 owner 与结算 |
| 合规资格不合格 / 积分争议 | 查脱敏原因并提交申诉工单 | `/console` 运营审核并记录结论与审计 |
| 同一 `owner_id` 被两个账号认领 | 第二个认领直接 `409` | 运营按申诉与设备证明裁定，不自动合并账号 |

**禁止自动合并两个已有账本历史的账号**：即使两个账号最终核验为同一自然人，也必须先由运营在 `/console` 审核 `IdentityGraph` 冲突与账本影响，再执行有审计的显式归属变更，避免通过「注册小号 → 合并」绕过风控。

### 4.5 账号注销

- 用户可在账号页申请注销：解绑所有联系方式、撤销所有刷新会话、设备凭证与配对码、撤销本人 edge 归属。
- 账本与审计按会计/合规要求保留不可变记录，仅保留不透明 `owner_id`/`subject_id`；明文联系方式删除、摘要不可逆。
- 未结算积分按条款处理（注销即放弃，不折现）；条款页需同步写明。

## 5. 存储与配置

新增 `AccountStore` trait 与 `ControllerAccountStore`，沿用 `ControllerInviteStore` 的安全模式：**0700 目录 / 0600 文件 / 序列化后写 `.tmp` + fsync + 原子 rename / 带 `version` 字段 / 损坏或版本不符启动 fail-closed**。

- 配置：`billing.accounts_file`（默认 `wal_dir/accounts.json`）；`billing.account.hmac_secret`（`SecretRef`，联系方式 HMAC 密钥；未配置时使用进程内零键，联系摘要不可跨重启比对）。不再需要 SMTP/SMS 或 OTP 发送配置。
- 持久化内容：`UserAccount`、`Contact`（HMAC 摘要 + 掩码 + `added_ts_ms`）、`RefreshSession`、`DeviceCredential`、`PairingCode`（SHA-256 摘要 + 过期/消费时间）、`AppealTicket`、`ConsumerCredential`（`cred_<hex>` 不可逆标识，不含明文消费凭证）。旧 `accounts.json` 缺少 `consumer_credentials` 时按默认空列表加载，向前兼容。
- 无登录挑战状态：不生成、不发送、不存储任何一次性验证码。
- 联系方式哈希使用带服务端密钥的 HMAC-SHA256（与 `hash_invite_code` 的无密钥 SHA-256 区分），避免对手机号/邮箱的离线字典枚举。
- 审计：只记录 `account_id`、`owner_id`、动作、结果、脱敏信息；不记录联系方式、配对码、令牌明文或原始 IP。

## 6. 接口清单

### 6.1 公开（无 RBAC、无账号令牌）

| 方法 | 路径 | 用途 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/account/terms` | 当前平台用户协议/隐私政策版本与链接 | 已实现 |
| `POST` | `/api/v1/account/pair` | `{pairing_code}` → `acc-` 令牌 + `HttpOnly` 刷新 Cookie | 已实现 |
| `POST` | `/api/v1/account/refresh` | Cookie → 换发 `acc-`（轮换刷新令牌），返回 `must_accept_terms` / `terms_version` 供条款升级重确认 | 已实现 |
| `POST` | `/api/v1/account/logout` | 撤销当前刷新会话并清 Cookie | 已实现 |

### 6.2 已授权设备 / 账号会话

| 方法 | 路径 | 用途 | 状态 |
|---|---|---|---|
| `POST` | `/api/v1/account/pairing-codes` | 持 `dev-` / `wlt-` / `acc-` 签发一次性 `pair-` 配对码 | 已实现 |

### 6.3 账号令牌（`Authorization: Bearer acc-...`）

| 方法 | 路径 | 用途 | 状态 |
|---|---|---|---|
| `GET` | `/api/v1/account/me` | 账号、owner/subject、掩码联系方式、条款状态、是否已认领 | 已实现 |
| `GET` | `/api/v1/account/wallet?limit=` | 按 `subject_id` 统一呈现贡献与消费账本余额及合并流水（带 `side` 标识） | 阶段 D 已实现 |
| `GET` / `POST` | `/api/v1/account/credentials` | 查看已绑定消费凭证 / 自助签发 `cred_<hex>` 或绑定已有凭证并调用 `risk.link(subject_id, "credential", ...)` | 阶段 D 已实现 |
| `POST` | `/api/v1/account/claim` | `{wallet_token}` 认领存量 owner | 已实现 |
| `POST` | `/api/v1/account/terms/accept` | `{terms_version}` 重新同意条款 | 已实现 |
| `GET` / `POST` | `/api/v1/account/contacts` | 查看掩码联系方式 / 添加可选联系方式线索（无需验证码） | 已实现 |
| `DELETE` | `/api/v1/account/contacts/{contact_id}` | 解绑联系方式（可删至空，非登录因子） | 已实现 |
| `GET` | `/api/v1/account/devices` | 设备凭证列表（不含令牌摘要明文） | 已实现 |
| `DELETE` | `/api/v1/account/devices/{device_id}` | 撤销设备凭证 | 已实现 |
| `GET` | `/api/v1/account/sessions` | 登录会话列表（含 `current` 标记，不含令牌摘要） | 已实现 |
| `DELETE` | `/api/v1/account/sessions/{session_id}` | 单点吊销登录会话；吊销当前会话时清 Cookie，写 `billing.account.session.revoke` 审计 | 已实现 |
| `GET` / `POST` | `/api/v1/account/appeals` | 申诉工单列表 / 提交（资格、积分、找回） | 已实现 |
| `POST` | `/api/v1/account/close` | 申请注销 | 已实现 |

### 6.4 既有钱包端点（路径不变，扩展令牌类型）

`billing_join_router` 上的 `wallet/summary`、`wallet/edges`、`wallet/entries`、`wallet/revoke` 保持路径与响应结构不变，仅把 `wallet_scope_from_headers()` 扩展为接受 `wlt-` / `dev-` / `acc-` 三类前缀；`dev-` 的 `revoke` 额外限制为本人 `edge_id`。

### 6.5 入网与运营侧增量

- `POST /api/v1/billing/join` 响应增 `device_token` 与 `account_id`，其余 `complete_join` 编排（归属绑定、身份图谱、条款接受、出口上报、合规分类）完全复用。
- `POST /api/v1/billing/invites` 的 `NewInvite` 增可选 `account_id`（已实施）：运营签发邀请码时可直接归属某个已存在的自然人账号，服务端校验 `account_id` 与 `owner_id` / `subject_id` 一致且账号未注销，否则 `400 account_not_found` / `account_owner_mismatch`；入网响应 `account_id` 与该账号一致，无需事后认领；旧入参不变。
- `/console` 增「自然人账号」与「申诉处理」分区（已实施，沿用现有 `billing_router` RBAC 与审计）：
  - `GET /api/v1/billing/user-accounts?limit=`（`viewer`）：账号、owner/subject、条款版本、掩码联系方式线索、设备凭证元数据、活跃会话/配对码/待处理申诉计数；**不返回 `contact_hash` 或任何令牌摘要**；
  - `DELETE /api/v1/billing/user-accounts/{account_id}/devices/{device_id}?reason=`（`admin`）：吊销单台设备凭证，写 `billing.account.device.revoke` 审计，不动账本；
  - `GET /api/v1/billing/appeals?status=`（`viewer`）：申诉工单，附带 owner 映射；
  - `POST /api/v1/billing/appeals/{ticket_id}/resolve`（`operator`）：`{"status":"resolved"|"rejected","resolution":"..."}` 结案，重复结案 `409`，写 `billing.account.appeal.resolve` 审计。

## 7. 前端解冻与体验

按 2026-12-24 冻结决策，阶段 A 落地后**已重启 `/portal`，并收窄为 GUI 缺失的能力**：

| 分区 | 内容 | 与 GUI 的关系 |
|---|---|---|
| 跨机配对 | 从已授权设备获取 `pair-` 配对码并粘贴配对；不出现验证码/密码输入框 | 解决换机后 `wlt-` 只在本机的问题 |
| 积分流水 | 按 `subject_id` 聚合贡献与消费两个账本的余额与 50/100/200 条合并明细（带贡献/消费侧标签），类型与状态中文标签 | GUI 只有汇总数字，无明细 |
| 合规资格与原因 | 每台设备的合格/不合格原因、脱敏出口网段、网络类型 | GUI 无此视图 |
| 我的设备 | 同 owner 多设备列表、脱敏状态、设备凭证撤销 | **去掉重复的概览指标卡与「撤销 edge 授权」入口**；撤销授权留在 GUI 或账号设备解绑 |
| 账号与安全 | 联系方式提示线索、条款版本、登录会话列表与单点吊销、设备凭证、签发配对码、消费凭证自助签发/绑定 | 新增，支撑找回与统一消费视图 |
| 申诉与帮助 | 提交/查看申诉工单 | 新增 |

- `/portal` 令牌策略：`acc-` 存 `sessionStorage` 走 `Authorization: Bearer`，`rfr-` 存 `HttpOnly; Secure; SameSite=Strict` Cookie，刷新时校验 `Origin`。
- 桌面 GUI（已实施）：`EdgeConfigFile` 与 `LocalConfig` 增 `#[serde(default)] device_token`，`auth_token()` 优先使用 `dev-`、为空回退旧 `wlt-`；「贡献明细」页增「生成配对码」入口（调用 `POST /api/v1/account/pairing-codes`），展示并复制一次性 `pair-` 码，无任何验证码/密码输入 UI。
- 官网 `platform-site/index.html` 的「无需注册账号」改为「无需注册账号即可入网；在设备间生成配对码后可在任意设备查看积分与申诉」，并同步条款页的联系方式收集、保存、注销与申诉渠道说明。

## 8. 分阶段实施与验收

| 阶段 | 范围 | 验收标准 |
|---|---|---|
| **A. 账号后端基座** ✅ 已实施 | `AccountStore`、`ControllerAccountStore`、`join` 自动建账号与 `dev-`、`pair-` 一次性配对码、`acc-`/`rfr-` 会话、`claim`、`dev-`/`acc-` 钱包鉴权扩展、可选联系方式与申诉、注销、单测/API 集成/e2e 持久化与损坏 fail-closed | 既有 `wlt-` 全部测试原样通过；运营 RBAC 令牌仍 401；join→`dev-` 签发 `pair-`→换 `acc-`→认领旧 `wlt-`→读 `wallet/summary|edges|entries`→`dev-` 只能撤销本设备→`acc-` 可撤销多设备；配对码一次性/过期/上限 401/409；账号状态重启保持、损坏启动 fail-closed |
| **B. 门户解冻** ✅ 已实施 | `/portal` 改为配对码接入（兼容 `dev-`/`wlt-` 换发配对码） + 收窄为 §7 的 6 个互补分区 + 申诉表单 + `portal_ui_test.cjs` 更新 + `refresh`/`logout` 同源 `Origin` 校验 | 移除重复概览卡与撤销授权入口；配对/刷新/401/条款重确认流程通过；mock + 无头浏览器实测 6 分区 390px 无横向溢出与 JS 异常；`docs/runbooks/billing.md` 解除冻结状态 |
| **C. 客户端与运营打通** ✅ 已实施 | `edge.json` `device_token`、GUI 配对码入口、`NewInvite.account_id`、`/console` 自然人账号与申诉分区 + 运营审校接口 | 旧 `edge.json` 加载无回归；新 edge 入网直接拿到 `dev-`；运营能审核申诉并吊销设备凭证，全部有审计；联系方式明文与令牌摘要不出现在运营响应 |
| **D. 消费侧与自助化** ✅ 已实施 | `ConsumerCredential` 持久化与向前兼容、`GET /api/v1/account/wallet`、`GET/POST /api/v1/account/credentials`、`risk.link(subject_id, "credential", ...)` 绑定、跨主体 fail-closed、`post_refresh` 返回条款状态、`/portal` 统一余额与凭证自助签发/绑定 | 同一账号的贡献与消费流水统一呈现；绑定后 `same_subject` 自交易不计分回归测试通过（且不误伤外部凭证）；跨主体绑定 409；条款升级后写操作 403 `terms_required`、刷新返回 `must_accept_terms`、重确认后恢复；无需运营介入即可完成换机/找回 |

## 9. 安全、合规与已确认口径

**上线前依赖**：正式平台域名与 HTTPS、条款/隐私政策的运营主体与投诉渠道公示、法务复核联系方式收集与注销条款。由于不对普通用户使用 OTP，**不再需要 SMTP 发送域名、SPF/DKIM 或短信服务资质**。

**隐私边界**：联系方式只存账号库，绝不进入 `IdentityGraph`、账本、审计 diff、网关准入文件或 Prometheus；`/console` 仅展示掩码。配对码与设备/访问令牌仅存 SHA-256 摘要，明文不落盘、不进日志与审计。

**已确认的 5 项默认口径（2026-12-24）**：

1. **不对普通用户使用 OTP**：入网自动建立账号 + `dev-` 设备凭证 + 一次性 `pair-` 配对码跨机登录；联系方式仅为可选通知/申诉线索，不作为登录因子；
2. 新账号 `owner_id = account_id`、`subject_id` 沿用 `complete_join` 生成的 `subj:<owner_id>`，存量认领不改写既有 ID；
3. 设备凭证使用新前缀 `dev-`，`wlt-` 仅作遗留兼容，前端同时接受两种；
4. 同一联系方式唯一对应一个账号，不自动合并两个已有账本历史的账号；
5. 注销后账本与审计保留不透明记录、联系方式删除、未结算积分按条款放弃。
