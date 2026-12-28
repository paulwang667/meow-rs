# MewEdge 桌面客户端「消费模式」阶段 3 设计规格（Draft）

- 状态：阶段 3.1 + 3.2 Implemented（bypass 主动管理、v2 还原快照与自定义直连后缀名单；真机放行仍待 G1）
- 日期：2026-12-25
- 适用包：`meow-edge-gui`（可选 `meow-billing` / `meow-controller` 零改动）
- 上游规格：`docs/specs/desktop-consumer-mode-design.md`（阶段 1 + 阶段 2 已实施）、`docs/specs/consumption-loop-design.md`、`docs/specs/launch-readiness-checklist.md`

## 1. 决策问题与结论摘要

阶段 2 已交付 macOS / Windows 系统代理开关与本机回环认证转发，但 `desktop-consumer-mode-design.md` §11 把阶段 3 留作「视数据再定：是否引入分流规则/TUN，或拆出独立消费客户端」。本规格给出取舍分析与可实施边界。

**结论（推荐）：阶段 3 做「轻量路由范围 + 系统代理体验收口」，不做 TUN、不拆包、不做通用规则引擎。**

| 候选方向 | 裁决 | 核心理由 |
|---|---|---|
| A. 引入分流规则（域名/GeoIP/规则订阅） | **仅做受限子集**：本机/内网 bypass + 少量自定义直连域名后缀 | 阶段 2 全局代理的最大实际痛点是内网、本地服务与国内直连站点受影响；用 OS bypass 与回环转发器本地后缀匹配即可解决，不需要规则引擎 |
| B. 引入 TUN / 虚拟网卡 / 全局透明代理 | **不做** | 需管理员权限与内核态路由/DNS 接管，真机矩阵（macOS/Windows 版本、Wi-Fi/有线切换、VPN 共存、企业策略）成本陡增；与 D7「不承诺匿名/解锁」的合规口径冲突；`meow-app` 虽有 `listener-tun`，但它是服务端入站能力，不等于桌面端可安全复用的分发形态 |
| C. 拆出独立消费客户端 | **不做** | 复用已签名的同一二进制与 `dev-` 设备凭证是零新增信任成本；拆包会复制发布签名、更新、托盘、崩溃恢复与真机验证成本，且把贡献端与消费端的积分闭环重新割裂 |

**阶段 3 交付物（建议两小步）**：

- **3.1（必做）**：系统代理 bypass 主动管理（本机/内网/回环直通）+ 还原快照扩展 + 可选 OS 密钥库加固（macOS Keychain / Windows DPAPI，0600 JSON 降级）。
- **3.2（视数据）**：回环转发器内「自定义直连域名后缀」名单（上限 50 条，仅后缀匹配，无正则、无 GeoIP、无 CIDR、不上传服务端）。

## 2. 阶段 2 留下的真实缺口

以下均基于已实施代码，是阶段 3 的出发点，而非假设：

| 缺口 | 代码现状 | 用户影响 |
|---|---|---|
| 未主动配置 bypass | `system_proxy.rs` 仅把原 `ProxyOverride` 原样保存并还原；macOS 未调用 `-setproxybypassdomains` | 开启系统代理后，本机回环、局域网 NAS/打印机/内网系统可能被送进 HTTP 代理，导致不可达或报错 |
| 还原快照对用户 bypass 变更不敏感 | `restore_action()` 在「仍指向本机回环」时直接写回 `original`（含原 bypass） | 若用户开着代理期间手动改了 bypass，退出还原会覆盖用户的手动修改 |
| 全量流量只能二选一 | `local_proxy.rs` 对所有 HTTP/CONNECT 请求一视同仁地注入 Basic 认证并转发上游 | 无法把「明确不需要代理的少数域名」留在本地直连 |
| 仅覆盖系统 HTTP/HTTPS 代理 | 回环转发器只处理 HTTP 绝对 URI 与 CONNECT；不设置 SOCKS5 系统代理 | 依赖 SOCKS5 的客户端、UDP 与游戏流量不自动走消费模式；需要这些能力的用户仍应使用 Clash 片段导出 |
| 明文密码落 0600 JSON | `~/.meow/consumer-state.json` 存 `ps_<32hex>` | 与 `edge.json` 同级信任（阶段 2 规格 §5 已列为可选加固项） |
| 真机项未放行 | S3、S9、S10、S11 与 UP-01~04 尚无真机执行记录 | 任何分流改动都会影响系统代理写入/还原与冲突检测，必须先有阶段 2 真机基线 |

## 3. 为什么不选 TUN 或拆包

### 3.1 TUN 的隐性成本大于收益

- **权限与信任**：TUN 需要安装虚拟网卡与系统级路由/管理员授权；对「低门槛消费客户端」而言，首次启动弹 UAC / macOS 系统扩展授权是显著转化流失点。
- **隐私与合规**：TUN 默认接管全部流量与 DNS，必须配套 DNS 策略、泄漏防护、进程例外与清晰的隐私告知；与 D7「不承诺匿名/解锁」及官网合规口径之间存在额外的解释成本。
- **真机矩阵**：`meow-app` 的 `listener-tun` 已含 Windows Wintun / IP Helper 与自动路由逻辑，但那是服务端入站语境；桌面端要覆盖 macOS 网络扩展、Windows 驱动签名、Wi-Fi/有线切换、企业 VPN 共存、休眠唤醒，验证成本远高于系统代理开关。
- **生态定位**：需要 TUN、FakeIP、GeoIP、规则订阅的用户本来就是成熟代理客户端用户，平台已通过 `GET /api/v1/account/connection` 导出 Clash/Mihomo 片段服务该人群，不应正面竞争。

### 3.2 拆包的成本没有对应收益

- 同包共存（已定决策 2）让贡献积分到消费连接的路径保持在同一已签名二进制内；拆包后需重新建立设备信任、分发签名、自动更新与账号配对链路。
- 两个客户端会制造「贡献端装了、消费端没装」的错位，反而抬高普通用户门槛。

## 4. 阶段 3 设计不变量（在 D1~D8 之上新增）

| 编号 | 不变量 |
|---|---|
| D9 | 分流只做**显式本机策略**（系统 bypass + 有限后缀直连名单），不做 GeoIP、规则订阅、FakeIP、DNS 劫持或隐式远程规则下发；平台网关不感知、不计费、不审计用户的分流名单 |
| D10 | 不因分流降低 D4/D5/D6 底线：明文 `ps_` 仍不进系统代理设置与日志；`connection` 契约不变；默认关闭、二次确认、冲突拒绝覆盖、0600 还原快照均保留 |
| D11 | 默认路由范围保守：阶段 3.1 只追加「本机/回环/私有网段」直通，且**不删除或改写用户原有 bypass**；任何用户可见的路由范围变更都需二次确认 |
| D12 | 不申请管理员权限、不安装虚拟网卡、不改系统路由表、不改 DNS 服务器设置 |
| D13 | `consumer-state.json` 与 `proxy-restore.json` 的路由字段以 `#[serde(default)]` 向前兼容；还原快照必须记录客户端托管的 bypass 片段，以便精确剔除而非粗暴覆盖 |
| D14 | 文案口径沿用 D7：说明「仅调整哪些地址不经本机代理」，不宣称匿名、解锁、绕过限制或保证出口 IP |

## 5. 技术方案

### 5.1 三层分工（由近及远）

```
应用请求
   │
   ├─ L1 OS 代理 bypass 命中 ────────────────────────> 直连（不经回环转发器）
   │     macOS: networksetup -setproxybypassdomains
   │     Windows: HKCU\...\Internet Settings\ProxyOverride
   │
   └─ 进入 127.0.0.1:<ephemeral> 回环转发器（local_proxy.rs）
         │
         ├─ L2 直连后缀命中（阶段 3.2）─────────────> 直连目标（不注入 Basic、不消耗积分）
         │     条件：仅公网目标 IP、禁私网/回环、禁转发认证头
         │
         └─ 其余流量 ────────────────────────────────> portal_endpoint:portal_port
               自动注入 Proxy-Authorization: Basic
               剥离客户端伪造的同名请求头
```

- **L1 是主战场**：覆盖本机、内网、局域网与用户原有 bypass，零额外解析成本、零新权限。
- **L2 是可选补充**：仅用于「少数指定域名不希望走平台」的场景，在现有回环转发器内扩展，不引入新进程、新监听端口或新依赖。
- **L3 平台侧零改动**：不新增后端接口，不下发规则，不修改 `consumer_auth` 双摘要或账本口径。

### 5.2 L1：系统代理 bypass 管理（阶段 3.1）

**写入内容**：

- 客户端托管的固定直通集合：`localhost;127.0.0.1;::1;*.local`（macOS 与 Windows 均适用；Windows 另保留 `ProxyOverride` 中的 `<local>` 语义）。
- 与用户原 bypass 合并去重，得到 `effective_bypass`；**永不删减用户原有条目**。
- macOS：`networksetup -setproxybypassdomains <service> <domain...>` 写入合并后的列表；还原时写回 `original.bypass`（若原为空则清空该服务 bypass 列表，仅保留系统默认行为）。
- Windows：`HKCU\...\Internet Settings\ProxyOverride` 写入合并后的分号分隔字符串，并随 `InternetSetOptionW` 通知一起生效；还原时写回 `original.bypass`。

**快照与归属判定**：

`ProxyRestoreSnapshot`（`~/.meow/proxy-restore.json`，0600，`version` 升为 2 并兼容读取 v1）新增：

```rust
pub struct ProxyRestoreSnapshot {
    pub version: u32,                 // 2；v1 读取时 managed_bypass 视为空
    pub original: SystemProxyConfig,  // 写入前的完整原值，含原 bypass
    pub local_host: String,
    pub local_port: u16,
    pub managed_bypass: String,       // 客户端本次追加的 bypass 片段（可精确剔除）
    pub written_ts_ms: u64,
    pub pid: u32,
}
```

`restore_action()` 扩展为：

1. 当前系统代理仍指向 `local_host:local_port` 且当前 bypass 等于「快照写入时的 effective bypass」→ `Restore`，写回 `original`（含原 bypass）。
2. 当前系统代理仍指向本机回环，但 bypass 已被用户手动修改 → **不覆盖 bypass**，仅把系统代理开关关闭 / 还原原 `host`/`port`/`enabled`，并把用户当前 bypass 原样保留；提示「已保留您手动调整的代理例外列表」。
3. 当前系统代理已等于 `original` → `AlreadyRestored`，只清快照。
4. 其他软件接管 → `OwnedByOther`，只清快照不覆盖对方设置（沿用 D6）。

这样既避免阶段 2 的「覆盖用户手动 bypass」，也不破坏 S9/S10/S12 的既有契约。

### 5.3 L2：自定义直连后缀名单（阶段 3.2，可选）

- 数据结构（`consumer-state.json` 增字段，`#[serde(default)]`）：

```rust
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    /// 当前阶段仅支持 "bypass_only" 与 "custom_direct"
    pub mode: RoutingMode,
    /// 最多 50 条小写域名后缀，形如 "example.com" / "corp.internal"；
    /// 仅接受 [a-z0-9.-]，禁止通配符、CIDR、正则与端口
    pub direct_suffixes: Vec<String>,
}
```

- 匹配语义：对 HTTP 绝对 URI 的 `Host` 与 CONNECT 的目标主机名做**后缀边界匹配**（`host == suffix || host.ends_with(&format!(".{suffix}"))`），大小写不敏感，先剥离末尾点；不匹配 IP 字面量。
- **直连分支安全约束（必须实现，否则不得放行阶段 3.2）**：
  1. 解析目标主机后校验 IP：拒绝回环、私有网段（RFC1918、ULA）、链路本地、组播与未指定地址；命中则直接返回错误，不建立连接（防 SSRF / DNS rebinding 把本机代理变成内网探测工具）。
  2. 直连分支只转发原始请求体，**不注入 `Proxy-Authorization`，也不透传客户端伪造的 `Proxy-Authorization`**；CONNECT 建立隧道后按字节双向转发。
  3. 连接与握手超时（建议 10 秒）、单连接读写超时、并发连接上限，防止本机恶意进程用回环端口耗尽资源。
  4. 仅监听 `127.0.0.1` 不变；不改变 `connection` 契约与计费路径（直连流量不产生平台 Capture 分录，UI 文案需明示「直连地址不经过平台、不消耗积分」）。
- 隐私：名单仅存本机 0600 状态文件，**不调用任何后端接口上传、不进日志、不进崩溃转储**。

### 5.4 可选加固：OS 密钥库（与 3.1 可并行）

沿用阶段 2 规格 §5 的加固选项：macOS Keychain（`generic password`，`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`）/ Windows DPAPI（`CryptProtectMemory` 或 `CryptProtectData`，当前用户作用域），Linux 与密钥库不可用时降级到 0600 JSON。只改 `RealBridge` 的 `load_consumer_state` / `save_consumer_state` / `clear_consumer_state` 实现，不改 `Bridge` trait、状态机与 UI 契约；迁移时先写新存储、确认读回一致再删除旧 JSON。

### 5.5 GUI 交互

在 `Screen::Connect` 的「系统代理」分区内扩展（不新增 Screen）：

- **阶段 3.1（已实施）**：固定采用 `bypass_only` 策略（本机与内网直通，其余经平台代理），不引入档位选择器；开启前二次确认文案说明将修改本机 HTTP/HTTPS 代理与代理例外列表、不影响其他设备、可随时一键还原、原有例外不删除、直连地址不经过平台也不消耗积分；断开时若发现用户手动改过 bypass，提示「已还原代理开关并保留您手动调整的代理例外列表」。
- **阶段 3.2（已实施）**：增加 `bypass_only` / `custom_direct` 档位选择与自定义直连域名后缀列表，支持增删、上限 50 条、输入校验与错误提示；切换档位或增删后缀时热更新回环转发器内存配置，不重建监听端口、不断开系统代理；凭证轮换/重签继承本地路由配置；托盘状态行只显示档位与条数，不含具体域名。
- 二次确认文案须说明：将修改本机 HTTP/HTTPS 代理与代理例外列表、不影响其他设备、可随时一键还原；直连地址不经过平台也不消耗积分。
- 托盘状态行显示当前档位与直连后缀条数（不含具体域名，避免截屏泄露用户访问偏好）。
- 切换档位时**不重建回环转发器、不断开系统代理**，只更新 `RoutingConfig` 与 OS bypass；密码轮换仍按 S12 仅更新内存凭据。

## 6. 安全与隐私分析

| 威胁 | 缓解 |
|---|---|
| 本机恶意进程滥用回环转发器探测内网 | 仅绑定 `127.0.0.1`；L2 直连分支解析后拒绝私网/回环/链路本地 IP；禁转发认证头；超时与并发上限 |
| 分流名单被误配导致绕过计费或用户误以为「全量加速」 | 名单仅本地、仅后缀、无远程下发；UI 明示直连不经过平台、不消耗积分；不承诺出口 IP 或解锁（D14） |
| 还原时覆盖用户手动修改的 bypass | 快照记录 `managed_bypass`；`restore_action()` 区分「客户端托管 bypass 未变」与「用户已改」，后者保留用户 bypass |
| 用户域名列表隐私泄露 | 不上传、不写日志、不进审计/崩溃转储、托盘只显示条数 |
| 密钥库不可用或迁移失败导致密码丢失 | 先写新存储并读回校验，再清理旧 0600 文件；任一失败保留旧文件并提示用户 |
| 不覆盖第三方代理（D6 回归） | 冲突检测、原值快照与 `OwnedByOther` 判定逻辑不变 |

## 7. 验收场景与测试矩阵

### 7.1 端到端验收场景（接续 S1~S12）

| 编号 | 场景 | 预期 |
|---|---|---|
| S13 | 开启系统代理后访问本机/局域网地址（如 `127.0.0.1`、`192.168.x.x`、`*.local`） | 由 L1 bypass 直连，不进入回环转发器，不消耗积分 |
| S14 | 开启状态下用户手动修改系统代理例外列表，随后断开 / 退出 / 崩溃恢复 | 还原系统代理开关与原 host/port，但保留用户手动新增的例外项，不粗暴覆盖 |
| S15 | 用户已有第三方系统代理时点「开启」 | 沿用 S10：拒绝覆盖并提示冲突；原代理与 bypass 均不变 |
| S16 | 阶段 3.2：添加 `example.com` 到直连后缀并访问该域名与 `a.example.com` | 两者直连且不注入 Basic；`notexample.com` 仍走代理并正常注入认证 |
| S17 | 阶段 3.2：尝试直连 `127.0.0.1` / 解析到私网 IP 的域名 | 拒绝建立连接，不绕过鉴权、不探测内网 |
| S18 | 阶段 3.2：切换路由档位 / 增删后缀 | 系统代理不断开、回环转发器不重建、密码不需要重新签发 |
| S19 | 凭证轮换 / 吊销 / 切回贡献模式 / 退出撤销授权 | 沿用 S12，且还原后 bypass 与开启前逐项一致 |

### 7.2 自动化测试落点

- `crates/meow-edge-gui/src/system_proxy.rs`：bypass 合并去重、effective bypass 计算、v1/v2 快照兼容、`restore_action()` 四种归属判定、用户手动改 bypass 的保留分支。
- `crates/meow-edge-gui/src/local_proxy.rs`：后缀边界匹配、IP 字面量不匹配、私网/回环 IP 拒绝、认证头不注入不转发、超时与并发上限。
- `crates/meow-edge-gui/tests/shell.rs`：档位切换、名单增删、凭证轮换不断开、吊销与退出还原、`FakeBridge` 覆盖 S13~S19 的离线状态机。
- 真机验证：macOS / Windows 上执行 S3、S9~S11、S13~S15、S18~S19，纳入 `docs/specs/launch-readiness-checklist.md` 的 UP-01~04 增补项。

## 8. 分期、放行闸门与重评条件

### 8.1 前置闸门（G1，必须先过）

阶段 2 的真机验收 S3、S9、S10、S11 与 UP-01~04 完成并记录；未通过前不启动阶段 3 代码改动，避免在一个尚未稳定的系统代理生命周期上叠加路由策略。

执行口径见 `docs/runbooks/g1-consumer-gate.md`（A 组 UP-01~04、B 组 S3/S9/S10/S11 为 G1 必过；C 组 S13~S19 为 G1 通过后的阶段 3 真机放行项），结果按 `docs/runbooks/g1-consumer-gate-results-template.md` 脱敏填写并留档。

### 8.2 实施分期

| 阶段 | 内容 | 放行条件 |
|---|---|---|
| 3.1（已实施） | L1 bypass 管理 + v2 还原快照 + 用户手动 bypass 保留；修复 Windows 还原空 `ProxyOverride` 时的残留；macOS 读取/写入 bypass domains 且还原时值未变则跳过写入以减少授权弹窗。OS 密钥库加固留待后续 | 离线单测与离线状态机测试（S13/S14/S15/S19）全绿；真机放行仍待 G1 |
| 3.2（已实施） | L2 自定义直连后缀名单（上限 50 条 + 保守公网 IP 校验覆盖所有解析地址 + 禁转发认证头 + 10s 握手与 60s 读写超时 + 64 并发上限）；档位/名单 UI 与热更新 | 离线单测与离线状态机测试全绿；S16/S17/S18 真机通过仍待 G1 |

### 8.3 何时重评 TUN 或独立客户端

不预设时间表，仅按数据触发评审：

- **重评 TUN**：出现足够比例的用户反馈「系统代理模式无法满足常用软件（如必须 TUN/UDP 的游戏或企业环境）」，且平台已具备 macOS/Windows 真机矩阵与隐私合规复查能力。
- **重评拆包**：消费用户与贡献用户的行为、发布节奏与信任边界出现明显冲突，且独立包的签名/更新/账号配对成本可被新增转化覆盖。

在触发前，需要高级分流的用户继续通过「复制 Clash/Mihomo 配置」导出到成熟客户端，平台保持与生态互补而非竞争。

## 9. 与既有规格的关系

- `docs/specs/desktop-consumer-mode-design.md` §11 的「阶段 3（视数据再定）」由本规格细化；§3 的 D1~D8 与 §4/§5/§6/§7 的阶段 1/2 契约全部不变。
- `docs/specs/consumption-loop-design.md` 的 `connection` 响应契约、双摘要鉴权、fail-closed 与计费口径不变；本规格不新增后端接口。
- `docs/specs/launch-readiness-checklist.md` 的平台化生产放行项仍不含消费模式；本规格的 S13~S19 作为独立产品迭代验收追加。
