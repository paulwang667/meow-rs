# Spec: 统一账号体系设计（贡献者 / 消费者 / 设备凭证）

Status: Proposed (2026-12-24) — 先出方案，定稿后分阶段实施
Scope: 为「喵节点」平台引入以联系方式（邮箱 / 手机号 + 验证码）为登录凭证的自然人账号，把现有 `wlt-` 只读钱包令牌降级为设备凭证，兼容旧 `~/.meow/edge.json`，并为 `/portal` 解冻与跨机查账、找回、申诉提供身份基座。
依赖：`docs/specs/edge-onboarding-plan.md`（P3「一个账号、一个钱包、双重身份」模型）、`docs/runbooks/billing.md`（贡献者门户冻结决策）、`platform-site/terms.html`（条款与隐私口径）。

## 1. 为什么要做

当前端上入网做到「粘贴邀请码 → 同意条款 → 后台服务常驻」，但身份凭证只有一把：加入时下发、保存在本机 `~/.meow/edge.json` 的 `wlt-<36 hex>`。它同时承担了「身份」「设备归属」「读取权限」三个角色，带来四个具体问题：

1. **换机/重装即失联**：令牌只在本机，贡献者门户 `/portal` 无法跨机查账（这也是 2026-12-24 冻结门户的直接原因）。
2. **令牌轮换破坏长期绑定**：`complete_join` 每次 join 都会轮换 `wallet_token`（包含幂等重入），旧令牌立刻失效；用户无法用「一个登录身份」管理多台设备。
3. **没有找回与申诉**：忘记/丢失本机令牌、设备被盗、合规资格被判不合格时，只能通过发放邀请码的线下渠道找运营。
4. **消费侧缺入口**：P3 模型中同一自然人可同时是贡献者与消费者（`consumer:<credential_hash>` / `provider:<owner_id>`），但消费凭证仍由平台签发，没有自助登录入口。

本方案的目标不是重做计费，而是**在不动账本与身份图谱不变量的前提下，补一层自然人账号与凭证分层**。

## 2. 不变量（不可降的底线）

| 编号 | 不变量 |
|---|---|
| A1 | 账本账户 ID 不变：`provider:<owner_id>`、`consumer:<credential_hash>` 与双分录 `Ledger` 不迁移、不重写。 |
| A2 | 身份图谱 `IdentityGraph` 仍只存不透明标识（`owner`/`edge`/`credential`/`credential_group`/`device`/`egress_ip`），**不存邮箱、手机号、姓名、IP 明文**；`subject_id` 冲突仍 fail-closed。 |
| A3 | 自交易不计分（`same_subject` → `release_for_risk`，原因 `risk:same_subject`）继续生效；账号合并不得绕过该检查。 |
| A4 | 积分仅限平台内使用、不可转让、不可兑换现金；账号体系不引入钱包提现或积分交易。 |
| A5 | 邀请码入网路径保持可用：未注册账号仍可用 `inv-...` 一步入网，账号注册/绑定对存量用户可选。 |
| A6 | 运营 RBAC 令牌（`viewer`/`operator`/`admin`）与用户账号令牌完全隔离，运营令牌调用用户钱包接口仍返回 401。 |
| A7 | 明文 OTP、登录密码、访问令牌、设备令牌、刷新令牌不落日志、不进审计 `diff`、不进 Prometheus；磁盘仅存 SHA-256 摘要。 |

## 3. 身份模型

### 3.1 对象关系

```
自然人 (Natural Person)
  └── Account  account_id = acct_<24 hex>          ← 联系方式（邮箱/手机号）登录
        ├── subject_id  subj:<account_id>           ← 身份图谱主体（不透明）
        ├── owner_id    acct_<24 hex>               ← provider:<owner_id> 账本归属
        ├── Contacts    email / phone（仅账号库持有哈希 + 掩码显示）
        ├── Terms      平台用户协议/隐私政策版本与接受时间
        ├── RefreshSession  多端登录会话（可逐个撤销）
        └── DeviceCredential  dev_<36 hex>          ← 每台边缘一把，仅只读本人钱包 + 撤销本设备
              └── edge_id（64 lowercase hex）
```

- **新账号**：`owner_id = account_id`，`subject_id = "subj:" + account_id`。因此 `provider:<owner_id>` 天然与账号一一对应，且 `owner_id` 仍满足 `validate_owner_id`（1..=128、无空白）。
- **存量贡献者**：`inv-...` 邀请时由运营任意指定了 `owner_id` / `subject_id`。认领（claim）时**保留原有 `owner_id` 与 `subject_id` 不变**，只在 `AccountStore` 中建立 `account_id → (owner_id, subject_id)` 映射，因此对账、历史流水、自交易关系零改动。
- **一个账号、多设备**：`ownership.list()` 按 `edge_id` 存归属，`get_wallet_edges()` 与 `get_wallet_entries()` 已按 `scope.owner_id` 过滤/聚合，无需改账本即可支持同一 owner 下多台边缘；`IdentityGraph` 中每台边缘各自有 `edge:<endpoint_id> → subject_id` 链接。
- **消费者身份**：消费凭证 `credential_hash` 仍由平台签发，但新增「账号 ↔ 消费凭证」绑定（在账号库记录 `credential_hash` 并调用 `risk.link(subject_id, "credential", credential_hash, ...)`），让已登录用户可在统一视图看到自己的消费侧记录，且 `same_subject` 自动覆盖自交易。

### 3.2 凭证分层

| 凭证 | 前缀 | 持有者 | 作用域 | 生命周期 |
|---|---|---|---|---|
| 账号访问令牌 | `acc-` | 浏览器 `/portal`、未来的用户门户 | 对应 `account_id` 的只读钱包、设备/联系方式/申诉管理 | 15 min，刷新换取 |
| 刷新令牌 | `rfr-`（Cookie 内） | 浏览器 | 仅能换发 `acc-` | 30 天，轮换、可撤销 |
| 设备凭证 | `dev-` | 桌面 GUI / 后台服务（`edge.json`） | 只读本人 `owner_id` 钱包摘要/设备/流水；**仅可撤销本设备归属** | 长期，解绑/撤销授权即失效 |
| 旧钱包令牌 | `wlt-` | 存量 `edge.json` / `/portal` | 与当前 `wallet_scope_from_headers` 完全一致（只读本人钱包 + 撤销本人 edge） | 邀请码撤销即失效；认领后作为遗留设备凭证继续可用直到轮换 |
| 入网码 | `enr-` | 已登录用户发给新设备 | 单次、10 min，绑定 `account_id`/`owner_id`/`subject_id`，可固定 `edge_id` | 一次性 |
| 出口上报令牌 | `rpt-` | 边缘后台服务 | 仅 `POST .../ingest/edges/{edge_id}/egress` | 每次 join 轮换（不变） |
| 运营令牌 | 既有 RBAC Bearer | `/console`、`/gateway`、运维 | 运营 API | 不变 |

**`wlt-` 降级的兼容策略（关键）**：

1. 既有 `Invite.wallet_token_hash` 与 `InviteStore::wallet_scope()` **保留不动**，`wallet_scope_from_headers()` 对 `wlt-` 的解析逻辑完全不变；旧 `edge.json`、旧 GUI、旧 `/portal` 登录方式零破坏。
2. 新增 `dev-` 设备凭证解析：按摘要查 `DeviceCredential`，返回 `WalletScope { owner_id, subject_id }` 并附带 `device_id` / `edge_id`；`post_wallet_revoke` 对 `dev-` 额外校验 `body.edge_id == device.edge_id`，防止一台设备撤销同账号下其他设备。
3. 账号访问令牌 `acc-` 解析：按摘要查 `RefreshSession`/`AccessToken` 归属的 `account_id`，取 `owner_id`/`subject_id`；允许撤销本人 owner 名下任意 edge（与账号管理权限一致）。
4. 三类令牌在同一 `wallet_scope_from_headers()` 中按前缀分派，确实认 RBAC 令牌继续 401（保持 `wallet_edges_and_entries_are_owner_scoped_and_redacted` 的边界断言）。
5. 新账号边缘入网时，`complete_join` 在返回 `report_token` 的同时返回 `device_token: dev-...`，`EdgeConfigFile` 增 `#[serde(default)] device_token: String`：GUI 优先用 `device_token`，为空则回退 `wallet_token`。**`wallet_token` 字段与轮换行为保留**，避免旧客户端解析失败。

## 4. 登录、认领与找回

### 4.1 验证码登录

- 渠道：邮箱验证码（优先）；手机号短信验证码作为可选渠道，未配置相应发送方时该渠道不可用并给出明确提示，不静默失败。
- 挑战码：6 位数字，TTL 10 min，服务端以 `HMAC-SHA256(server_secret, contact + code + challenge_id)` 存摘要；最多 5 次校验，错误一次计数 +1，超过即作废；校验成功立即消费。
- 限流：同一联系方式 60 s 内 1 次、1 h 内 5 次、24 h 内 10 次；同一来源 IP 1 h 内 20 次；超限返回统一的 `429` 而不透露该联系方式是否已注册。
- 防枚举：`POST /api/v1/account/otp/send` 与 `POST /api/v1/account/login` 对「已注册 / 未注册」返回相同的 202 / 401 文案；新账号在首次成功登录时创建。
- 条款：首次登录必须同意当前平台用户协议与隐私政策并记录 `terms_version`；条款版本升级后 `GET /api/v1/account/me` 返回 `must_accept_terms: true`，写操作（除注销/退出）被 `403 terms_required` 拦截，直至调用 `POST /api/v1/account/terms/accept`。**这与边缘协议 `residential-edge-v1` 及 `EdgeAuthenticityStore.policy().terms_version` 是不同维度，互不覆盖。**

### 4.2 存量贡献者认领（claim）

未注册账号的存量用户凭「设备持有证明 + 已验证联系方式」把旧 `owner_id` 认领到新账号：

1. 用户用邮箱/手机号 + OTP 登录，得到 `acc-` 令牌（此时账号尚无 owner）。
2. 用户在门户/GUI 提交当前 `edge.json` 中的 `wlt-` 令牌：`POST /api/v1/account/claim { wallet_token }`。
3. 服务端解析 `InviteStore::wallet_scope(&hash(wallet_token))` 得到 `(legacy_owner_id, legacy_subject_id)`，并检查：
   - `AccountStore` 中该 `(owner_id, subject_id)` 尚未被其他账号认领（冲突 → `409 conflict`，转人工申诉）；
   - 对应邀请未被撤销（已撤销的 `wlt-` 不能认领）；邀请**过期不影响认领**，因为 `wallet_scope()` 本来就不检查到期时间；
   - 若该 `owner_id` 已在身份图谱中链接到另一 `subject_id`，fail-closed。
4. 原子写入 `account.owner_id`/`account.subject_id`，并把该 `wlt-` 登记为账号的遗留设备凭证（关联 `invite.joined_edges`）；账本与身份图谱不写任何新记录。
5. 认领后用户可继续用旧 `wlt-` 入网/查询，也可在门户「设备凭证」页逐个换发 `dev-`；旧 `wlt-` 在下一次该设备 join 轮换后自然退出历史。

> **顺序陷阱**：`complete_join` 每次 join 都会轮换 `wallet_token`。因此必须**先认领、再换发设备凭证**；不允许在旧令牌已轮换后凭旧令牌认领。若发生令牌丢失，走人工申诉（见 4.3）。

### 4.3 找回与申诉

| 场景 | 自助路径 | 兜底路径 |
|---|---|---|
| 换机/重装，旧 `edge.json` 丢失 | 账号登录 `/portal` 查流水与设备；用「入网码」在新设备上生成新 `edge.json` | 运营核验联系方式后重置设备列表 |
| 忘记绑定的联系方式 | 已绑定另一联系方式时通过另一渠道登录解绑/重绑 | 人工申诉 + 设备持有证明（旧 `wlt-` 或 edge 私钥签名挑战）+ 运营审核 |
| 设备被盗 / 异常归属 | 账号内撤销对应设备凭证与 edge 归属 | 运营冻结 owner 与结算 |
| 合规资格不合格 / 积分争议 | `/portal` 查看脱敏原因并提交申诉工单 | `/console` 运营审核并记录结论与审计 |
| 同一 `owner_id` 被两个账号认领 | 第二个认领直接 `409` | 运营按申诉与设备证明裁定，不自动合并账号 |

**禁止自动合并两个已有账本历史的账号**：即使两个账号最终验证为同一自然人，也必须先由运营在 `/console` 审核 `IdentityGraph` 冲突与账本影响，再执行有审计的显式归属变更，避免通过「注册小号 → 合并」绕过风控。

### 4.4 账号注销

- 用户可在账号页申请注销：解绑所有联系方式、撤销所有刷新会话与设备凭证、撤销本人 edge 归属。
- 账本与审计按会计/合规要求保留不可变记录，仅保留不透明 `owner_id`/`subject_id`；明文联系方式删除、摘要不可逆。
- 未结算积分按条款处理（注销即放弃，不折现）；条款页需同步写明。

## 5. 存储与配置

新增 `AccountStore` trait 与 `ControllerAccountStore`，沿用 `ControllerInviteStore` 的安全模式：**0700 目录 / 0600 文件 / 序列化后写 `.tmp` + fsync + 原子 rename / 带 `version` 字段 / 损坏或版本不符启动 fail-closed**。

- 配置：`billing.accounts_file`（默认 `wal_dir/accounts.json`）；`account.email`（SMTP host/port/from/tls/超时）与 `account.sms`（可选 provider）；`account.otp_ttl_secs`、`account.access_ttl_secs`、`account.refresh_ttl_secs`。
- 持久化内容：`Account`、`Contact`（哈希 + 掩码）、`RefreshSession`、`DeviceCredential`、`EnrollmentCode`、`AppealTicket`。
- OTP 挑战可仅存进程内存（TTL 10 min，重启即作废未完成的登录，不影响既有会话与凭证），降低磁盘上的敏感面。
- 联系方式哈希使用带服务端密钥的 HMAC-SHA256（与 `hash_invite_code` 的无密钥 SHA-256 区分），避免对手机号/邮箱的离线字典枚举。
- 审计：只记录 `account_id`、`owner_id`、动作、结果、脱敏信息；不记录联系方式、OTP、令牌明文或原始 IP。

## 6. 接口清单

### 6.1 公开（无 RBAC、无账号令牌）

| 方法 | 路径 | 用途 |
|---|---|---|
| `POST` | `/api/v1/account/otp/send` | `{channel, contact}` 发送验证码，统一 202 |
| `POST` | `/api/v1/account/login` | `{channel, contact, code, accepts_terms?, terms_version?}` → `acc-` 令牌 + 设置 `HttpOnly` 刷新 Cookie |
| `POST` | `/api/v1/account/refresh` | Cookie + `Origin` 校验 → 换发 `acc-` |
| `POST` | `/api/v1/account/logout` | 撤销当前刷新会话并清 Cookie |
| `GET` | `/api/v1/account/terms` | 当前平台用户协议/隐私政策版本与链接（类似 `/join/terms`） |

### 6.2 账号令牌（`Authorization: Bearer acc-...`）

| 方法 | 路径 | 用途 |
|---|---|---|
| `GET` | `/api/v1/account/me` | 账号、owner/subject、掩码联系方式、条款状态、是否已认领 |
| `POST` | `/api/v1/account/claim` | `{wallet_token}` 认领存量 owner |
| `POST` | `/api/v1/account/terms/accept` | `{terms_version}` 重新同意条款 |
| `GET` / `POST` | `/api/v1/account/contacts` | 查看掩码联系方式 / 验证码绑定新联系方式 |
| `DELETE` | `/api/v1/account/contacts/{contact_id}` | 解绑联系方式（至少保留一个） |
| `GET` | `/api/v1/account/devices` | 设备凭证列表（不含令牌摘要明文） |
| `POST` | `/api/v1/account/devices/enrollment` | 签发 `enr-` 入网码（绑定账号，可指定 `edge_id`） |
| `DELETE` | `/api/v1/account/devices/{device_id}` | 撤销设备凭证 |
| `GET` / `POST` | `/api/v1/account/appeals` | 申诉工单列表 / 提交（资格、积分、找回） |
| `POST` | `/api/v1/account/close` | 申请注销 |

### 6.3 既有钱包端点（路径不变，扩展令牌类型）

`billing_join_router` 上的 `wallet/summary`、`wallet/edges`、`wallet/entries`、`wallet/revoke` 保持路径与响应结构不变，仅把 `wallet_scope_from_headers()` 扩展为接受 `wlt-` / `dev-` / `acc-` 三类前缀；`dev-` 的 `revoke` 额外限制为本人 `edge_id`。

### 6.4 入网与运营侧增量

- `POST /api/v1/billing/join` 增可选 `enrollment_code`（与 `invite_code` 二选一）：由入网码解析 `owner_id`/`subject_id`，其余 `complete_join` 编排（归属绑定、身份图谱、条款接受、出口上报、合规分类）完全复用；响应增 `device_token`。
- `POST /api/v1/billing/invites` 的 `NewInvite` 增可选 `account_id`：运营签发邀请码时直接归属某个账号，避免事后认领；旧入参不变。
- `/console` 增「账号」与「申诉处理」只读/审核分区（沿用现有 RBAC：`viewer` 只读、`operator`/`admin` 处理），可查看账号与 owner/subject 映射、设备凭证吊销、申诉结案；不展示联系方式明文。

## 7. 前端解冻与体验

按 2026-12-24 冻结决策，**账号体系落地后重启 `/portal`，并收窄为 GUI 缺失的能力**：

| 分区 | 内容 | 与 GUI 的关系 |
|---|---|---|
| 登录 | 邮箱/手机号 + OTP；过渡期保留「使用设备令牌继续」（`wlt-` / `dev-`） | 让用户先登录再跨机查账 |
| 积分流水 | 50/100/200 条明细，类型与状态中文标签 | GUI 只有汇总数字，无明细 |
| 合规资格与原因 | 每台设备的合格/不合格原因、脱敏出口网段、网络类型 | GUI 无此视图 |
| 我的设备 | 同 owner 多设备列表、脱敏状态、设备凭证撤销 | **去掉重复的概览指标卡与「撤销 edge 授权」入口**；撤销授权留在 GUI 或账号设备解绑 |
| 账号与安全 | 联系方式、条款版本、登录会话、设备凭证 | 新增，支撑找回 |
| 申诉与帮助 | 提交/查看申诉工单 | 新增 |

- `/portal` 令牌策略：`acc-` 存 `sessionStorage` 走 `Authorization: Bearer`，`rfr-` 存 `HttpOnly; Secure; SameSite=Strict` Cookie，刷新时校验 `Origin`；与原「令牌仅存 sessionStorage」口径相比，刷新令牌不暴露给脚本，降低 XSS 影响面。
- 桌面 GUI：`EdgeConfigFile` 增 `device_token` 并在钱包请求中优先使用；增加「绑定账号」入口（展示一次性入网码或引导在 `/portal` 完成绑定），不重复实现 OTP 登录 UI。
- 官网 `platform-site/index.html` 的「无需注册账号」改为「无需注册账号即可入网；绑定账号后可在任意设备查看积分与申诉」，并同步条款页的联系方式收集、保存、注销与申诉渠道说明。

## 8. 分阶段实施与验收

| 阶段 | 范围 | 验收标准 |
|---|---|---|
| **A. 账号后端基座** | `AccountStore`、`ControllerAccountStore`、OTP 登录/刷新/条款、`claim`、`dev-` 设备凭证与 `acc-` 钱包鉴权扩展、基础单测与 API 集成测试 | 既有 `wlt-` 全部测试原样通过；运营 RBAC 令牌仍 401；新账号登录→认领旧 `wlt-`→读取 `wallet/summary|edges|entries`→`dev-` 只能撤销本设备→`acc-` 可撤销多设备；限流/枚举/条款拦截足量覆盖；损坏账号库启动 fail-closed |
| **B. 门户解冻** | `/portal` 改账号登录 + 收窄为 §7 的互补分区 + 申诉表单 + `portal_ui_test.cjs` 更新 | 移除重复概览卡与撤销授权入口；账号登录/刷新/401/条款重确认流程通过；mock + 无头浏览器实测无横向溢出与 JS 异常；`docs/runbooks/billing.md` 解除冻结状态 |
| **C. 客户端与运营打通** | `edge.json` `device_token`、GUI 绑定入口、`enrollment_code` 入网、`/console` 账号与申诉分区 | 旧 `edge.json` 加载无回归；新 edge 入网直接拿到 `dev-`；运营能审核申诉并吊销设备凭证，全部有审计 |
| **D. 消费侧与自助化** | 按 `subject_id` 的统一钱包视图、消费凭证绑定与自助签发、联系方式找回、条款升级重确认 | 同一账号的贡献与消费流水统一呈现；自交易不计分回归测试通过；无需运营介入即可完成换机/找回 |

## 9. 安全、合规与待确认决策

**上线前依赖**：SMTP 发送域名与 SPF/DKIM（或短信服务资质与签名）、正式平台域名与 HTTPS、条款/隐私政策的运营主体与投诉渠道公示、法务复核联系方式收集与注销条款。缺少邮件/短信提供方时账号登录关闭，邀请码入网与旧 `wlt-` 流程不受影响。

**隐私边界**：联系方式只存账号库，绝不进入 `IdentityGraph`、账本、审计 diff、网关准入文件或 Prometheus；`/console` 仅展示掩码。

**定稿前需拍板的默认口径**（如无异议即按此实施）：

1. 登录渠道默认先做**邮箱 + OTP**，短信作为可配置第二阶段；
2. 新账号 `owner_id = account_id`、`subject_id = "subj:" + account_id`，存量认领不改写既有 ID；
3. 设备凭证使用新前缀 `dev-`，`wlt-` 仅作遗留兼容，前端同时接受两种；
4. 同一联系方式唯一对应一个账号，不自动合并两个已有账本历史的账号；
5. 注销后账本与审计保留不透明记录、联系方式删除、未结算积分按条款放弃。
