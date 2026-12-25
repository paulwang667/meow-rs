# G1 闸门真机验收 Runbook（桌面消费模式）

适用范围：`docs/specs/desktop-consumer-mode-design.md` §10（S1–S12）、`docs/specs/desktop-consumer-mode-phase3-design.md` §7–§8（S13–S19）、`docs/specs/launch-readiness-checklist.md` §一（UP-01~04）。
配套记录模板：`docs/runbooks/g1-consumer-gate-results-template.md`。
数据面物理脚本：`deploy/iroh-relay/verify-realnode.sh`。

本 runbook 只覆盖**离线测试无法替代的物理真机项**；离线单测与状态机测试的通过是执行本闸门的前置条件，不重复计分。

---

## 0. 闸门定义与判定规则

### 0.1 分组

| 组 | 项 | 性质 | 通过后的解锁 |
|---|---|---|---|
| **A 组** | UP-01、UP-02、UP-03、UP-04 | G1 必过（数据面物理真机） | 真实住宅节点与自建 relay 可承载生产流量 |
| **B 组** | S3、S9、S10、S11（+ 建议 S12） | G1 必过（阶段 2 系统代理真机） | 桌面消费模式系统代理开关可放行 |
| **C 组** | S13、S14、S15、S16、S17、S18、S19 | G1 之后的阶段 3 放行项 | 3.1 bypass 管理与 3.2 自定义直连后缀名单可放行 |

G1 的正式定义见 `desktop-consumer-mode-phase3-design.md` §8.1：**A 组全部 + B 组 S3/S9/S10/S11 完成并记录**。C 组不阻塞 G1 判定，但必须在阶段 3 真机放行前独立完成；建议在同一轮真机会话中顺带执行，避免重复搭建环境。

### 0.2 判定口径（fail-closed）

- 每项只能是 `PASS` / `FAIL` / `BLOCKED` / `N/A` 四态之一；`BLOCKED` 与 `N/A` **不等于 PASS**，必须写明原因和书面豁免或补测计划。
- 必过项任一 `FAIL` 或 `BLOCKED` → G1 不通过，不得进入阶段 3 放行或对外灰度。
- 证据必须是当次真机可核验的输出（命令输出、脱敏截图、账本分录哈希/时间戳、崩溃后的快照内容）；不得用离线测试或历史记录顶替。
- 平台覆盖下限：B/C 组 **macOS 与 Windows 各至少 1 台**；A 组 UP-01 要求 **≥2 台不同家庭住宅 PC**。

### 0.3 脱敏红线（写入结果记录前必须遵守）

**严禁写入结果记录、截图、日志或提交到仓库**：`proxy_pass`（`ps_` 开头）、`acc-`/`rfr-`/`dev-`/`wlt-` 令牌、一次性 `pair-` 配对码、controller Bearer secret、ingest token、`edge.key`、完整 `cred_<36hex>`、电子邮箱、真实姓名、家庭宽带公网 IP。

允许记录：本机回环临时端口、活动网络服务名（如 `Wi-Fi`）、`ProxyOverride` 中的非内网项或掩码后条目、状态文件权限与字段存在性、账号 ID 前 8 位、账本分录类型与时间戳、证据文件在私密目录中的路径。

---

## 1. 执行前准备

### 1.1 代码与构建基线

```bash
git rev-parse HEAD                                   # 记录到结果表「二进制 commit」
cargo fmt --all -- --check
cargo clippy -p meow-edge-gui -p meow-billing -p meow-controller --all-targets -- -D warnings
cargo check --workspace --all-targets
cargo test -p meow-edge-gui -p meow-billing --no-fail-fast
cargo build --release
node --test tests/*.cjs
```

记录 `HEAD` 短哈希、构建时间、目标平台（macOS arm64 / Windows x64）与构建机器。结果记录必须与这个 commit 绑定；期间若改动代码，需重新跑受影响的项。

### 1.2 环境与账号前置

| 前置 | 要求 |
|---|---|
| 住宅 PC | ≥2 台不同家庭网络，可运行 `meow iroh-edge`（含 iroh feature）与 `curl` |
| Relay | UP-02 要求的 ≥2 区域自建 `iroh-relay`（TLS/ACME + allowlist），以及 UP-03 的 UDP/443 阻断环境 |
| 控制面 | 可达的 controller + gateway，持有 `GATEWAY_ID`、`SOCKS_URL`、`API_URL`、`API_TOKEN` |
| 桌面账号 | 已在 `/portal` 完成无 OTP 配对，持有设备凭证 `dev-`；账号有足够贡献积分可划转为消费凭证 |
| 消费入口 | `GET /api/v1/account/connection` 返回 `configured: true`、`consumption_enabled: true`，`endpoint`/`port` 指向生产网关 |
| 桌面版本 | 已签名官方包（内置 Ed25519 公钥验签通过）；不使用未签名本地开发包做 G1 判定 |
| 证据目录 | 私密目录（如 `~/meow-g1-evidence/<date>/`，0700），**不放在 git 仓库内** |

### 1.3 状态文件与系统代理基线采集

在**每次开启系统代理前**采集一次基线，用于还原比对。

**macOS**

```bash
SERVICES=$(networksetup -listallnetworkservices | sed -n '2,$p' | sed 's/^\* *//' | sed '/^$/d')
SERVICE=$(printf '%s\n' "$SERVICES" | grep -i '^Wi-Fi$' || true)
[ -n "$SERVICE" ] || SERVICE=$(printf '%s\n' "$SERVICES" | head -1)
echo "SERVICE=$SERVICE"
networksetup -getwebproxy "$SERVICE"
networksetup -getsecurewebproxy "$SERVICE"
networksetup -getproxybypassdomains "$SERVICE"
ls -l ~/.meow/edge.json ~/.meow/consumer-state.json ~/.meow/proxy-restore.json 2>&1
```

说明：客户端 `active_service()` 优先选 `Wi-Fi`，否则取第一个未禁用服务；若本机活动服务不同，以 `networksetup -listallnetworkservices` 的实际结果为准并记录。

**Windows（PowerShell）**

```powershell
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
  Select-Object ProxyEnable, ProxyServer, ProxyOverride | Format-List
Get-ChildItem "$env:USERPROFILE\.meow" -Force | Select-Object Name, Length, LastWriteTime
```

基线要求：`proxy-restore.json` 不存在（若存在先按 §5.1 处理残留快照）；三个 0600 状态文件权限正确（macOS/Linux `ls -l` 显示 `-rw-------`；Windows 检查仅当前用户 ACL）。

---

## 2. A 组：UP-01~04 数据面物理真机

统一执行 `deploy/iroh-relay/verify-realnode.sh`（已内置 4 项的可执行检查）。在每个住宅 PC 上分别执行并保留完整脱敏输出。

```bash
GATEWAY_ID=<full-gateway-id> \
SOCKS_URL=socks5h://<gateway-host>:<port> \
API_URL=<http-or-https>://<gateway-host>:9090 \
API_TOKEN=<controller-secret> \
OWNER_CONSENT=self \
./deploy/iroh-relay/verify-realnode.sh --key ./edge.key

# UP-04 小时级 soak（至少一轮）
SOAK_SECS=3600 CONCURRENCY=8 <同上环境变量> \
  ./deploy/iroh-relay/verify-realnode.sh --key ./edge.key
```

| 项 | 物理验收动作 | PASS 判定 | 证据 |
|---|---|---|---|
| UP-01 | 两台不同家庭 PC 启动 edge；比对 `iroh-edge-id` 完整 64-hex 跨重启稳定；经 SOCKS5 访问出口探测，对比 edge 本机 egress IP；kick 后同 id 重连；不配置任何入站端口转发 | 完整 id 稳定、出口 IP == 本机 egress、重连 id 不变、重启与重连无需端口转发；两台均满足 | 两次 `iroh-edge-id` 输出、egress 探测结果、gateway `/api/iroh/edges` 脱敏片段 |
| UP-02 | 关闭公网 n0 relay（`relay-urls` 仅指向自建 relay），在 ≥2 区域各部署认证 relay 后从住宅 PC 注册并跑 SOCKS5 流量 | edge 成功注册并承载流量；n0 不可达；未授权 EndpointId 被 relay 拒绝 | relay 区域清单、edge 启动参数（脱敏）、连通性与拒绝记录 |
| UP-03 | 在 UDP/443 被阻断的网络（按 `deploy/iroh-relay/wss-fallback.conf.example` 的 nftables 步骤）配置 `wss://` relay URL 并跑 SOCKS5 流量 | 阻断 UDP/443 后仍经 wss 连上 gateway 且 SOCKS5 `generate_204` 返回 204 | 阻断规则输出、wss URL（不含凭据）、curl 204 输出 |
| UP-04 | N edge × M 并发持续运行 + `SOAK_SECS=3600` 小时级 soak；观察 relay 比例、连接泄漏与串线；触发 circuit open→half-open→closed 恢复 | 无连接泄漏、无串线、出口 IP 与目标一致；relay 比例与 ump 指标稳定；熔断可恢复；小时级无内存持续增长 | 并发与 soak 输出、指标快照、熔断恢复日志 |

> 脚本内的 token 与 edge key 仅用于内存运行，不落盘到结果记录。若脚本因环境原因中止，记录 `BLOCKED` 与具体失败步骤，不得改判为 PASS。

---

## 3. B 组：阶段 2 系统代理真机（G1 必过）

### 3.1 共享前置

1. 启动桌面 GUI，完成 S1/S2：进入消费模式 → 应用内确认条款 → 划转积分并签发凭证（`proxy_pass` 一次性落盘到 `~/.meow/consumer-state.json`，权限 0600，禁止抄录明文）。
2. 确认 `~/.meow/proxy-restore.json` 不存在，系统代理处于 §1.3 记录的基线。
3. 检查 GUI 日志与系统网络设置中无明文 `ps_`；检查结果记录中不出现明文。

**系统代理读取命令速查**

| 平台 | HTTP 代理 | HTTPS 代理 | 例外列表 |
|---|---|---|---|
| macOS | `networksetup -getwebproxy "$SERVICE"` | `networksetup -getsecurewebproxy "$SERVICE"` | `networksetup -getproxybypassdomains "$SERVICE"` |
| Windows | `Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' \| Select ProxyEnable,ProxyServer,ProxyOverride` | 同左（`https=...` 段） | `ProxyOverride` |

### 3.2 S10：第三方代理冲突拒绝（先于 S11）

1. 按 §1.3 基线，手动设置第三方系统代理（如 `127.0.0.1:7890`），记录 `host`/`port`/`bypass`。
2. 在 GUI 中点击「开启系统代理」并完成二次确认。
3. 记录提示内容与系统代理实际值。

**PASS 判定**：GUI 明确提示冲突/拒绝覆盖；系统代理的 `enabled`/`host`/`port`/`bypass` 与手动设置逐项一致；`proxy-restore.json` 未生成。随后手动还原第三方代理到基线。

### 3.3 S11：二次确认后开启 + 回环认证转发

1. 基线状态下点击「开启系统代理」，核对二次确认文案包含「修改本机 HTTP/HTTPS 代理设置、不影响其他设备、可随时一键还原」（阶段 3.1 起还应说明「本机与内网直通、原有例外不删除、保留手动调整的例外列表」）。
2. 点「确认开启」，读取系统代理与 `~/.meow/proxy-restore.json`（`version`、`original`、`managed_bypass`、`effective_bypass`、`local_host`、`local_port`、`pid`）。
3. 校验系统设置与日志中**无明文密码**：macOS `networksetup -getwebproxy`/`-getsecurewebproxy` 的输出只含 `127.0.0.1:<临时端口>`；Windows `ProxyServer` 只含 `http=127.0.0.1:<port>;https=127.0.0.1:<port>`；GUI 与内核日志 `grep 'ps_'` 无命中。
4. 用本地回环端口验证转发与鉴权（curl 不读取 macOS 系统代理设置，须显式 `-x`）：

```bash
PORT=<从 proxy-restore.json 读出的 local_port>
curl -x "http://127.0.0.1:$PORT" -fsS --max-time 30 \
  https://www.gstatic.com/generate_204 \
  -o /dev/null -w 'http_code=%{http_code} http_version=%{http_version} time_total=%{time_total}\n'
```

5. 若本轮同时执行 S3，检查计费侧产生 `Capture` 分录（见 §3.4）。

**PASS 判定**：系统代理指向 `127.0.0.1:<临时端口>`（HTTPS 同理）；转发器自动注入 Basic 认证并得到 204；系统设置、快照、日志与结果记录中均无明文密码；快照权限 0600 且字段完整。

### 3.4 S3：消费凭证入站鉴权与计费

通过 S11 打开的回环端口发起 `generate_204` 请求（本地转发器自动注入 `proxy_user`/`proxy_pass` 的 Basic 认证，明文不出现在命令行、日志或结果记录中），然后核对计费：

```bash
# 用受限设备会话调用（令牌通过环境变量传入，不落盘）
curl -fsS -H "Authorization: Bearer $ACC_TOKEN" \
  "$API_URL/api/v1/account/usage?days=1"
curl -fsS -H "Authorization: Bearer $ACC_TOKEN" \
  "$API_URL/api/v1/account/statements?days=1"
```

**PASS 判定**：`http_code=204`；`usage` 中当日 `Capture` 消费积分与 `billable_bytes` 增加；`statements` 或账本 WAL 中出现对应的 `Capture` 分录（记录分录类型与时间戳即可，不记录凭据）；错误密码对照请求返回 407/401 且不产生 `Capture`。

### 3.5 S9：异常退出与崩溃恢复

1. 保持系统代理开启（`proxy-restore.json` 存在）。
2. 强制杀死 GUI 进程，使 Drop / 信号钩子无法执行：
   - macOS：`kill -9 <GUI_PID>`（或用「强制退出」）
   - Windows：`Stop-Process -Id <PID> -Force`（或任务管理器「结束任务」）
3. 检查系统代理**此时仍指向本机回环**（证明是异常退出而非正常还原），`proxy-restore.json` 仍在。
4. 重新启动 GUI，观察连接模式提示「已自动还原系统代理设置」，再次读取系统代理与快照文件。

**PASS 判定**：重启后按快照还原为 §1.3 基线（v2 快照下若用户未手动改 bypass，则 bypass 也逐项一致）；`proxy-restore.json` 已清除；GUI 提示已自动还原；回环端口已释放。

**增补（同一轮验证）**：开启系统代理期间切换 Wi-Fi ↔ 有线 / 网络服务变化，记录是否出现残留或误还原；若平台行为与预期不符，单独记为 `BLOCKED` 并附现场输出，不静默忽略。

### 3.6 S12（建议执行）：凭证轮换、吊销、切模式与退出撤销

| 子场景 | 动作 | PASS 判定 |
|---|---|---|
| 轮换不断开 | 开启系统代理后点「轮换密码」 | 系统代理仍指向原 `127.0.0.1:<port>` 且 `generate_204` 仍为 204；转发器内存凭据更新，旧密码被拒 |
| 吊销还原 | 点「吊销凭证」或在 `/portal` 吊销 | 网关立即拒绝新连接；系统代理还原基线，快照清除 |
| 切回贡献模式 | 从消费模式切回贡献模式 | 系统代理还原基线，快照清除，回环端口释放 |
| 退出撤销授权 | 点「退出并撤销授权」 | 派生 `acc-` 立即 401；系统代理还原基线，快照清除 |

---

## 4. C 组：阶段 3 真机放行（G1 通过后执行）

前置：G1（A+B）已判 PASS 并记录。C 组同样在 macOS 与 Windows 各至少 1 台执行；结果单独记录在同一份结果表的 C 组章节。

| 项 | 执行步骤 | PASS 判定 |
|---|---|---|
| S13 | 开启系统代理后访问 `127.0.0.1`、`192.168.x.x`、`*.local` 本机/局域网服务 | 由 L1 bypass 直连；回环转发器无对应连接记录；`usage` 无新增 `Capture` |
| S14 | 开启状态下手动修改系统代理例外列表（新增一项），再分别走「断开」「退出」「崩溃恢复」三条路径（每条重新开启并重做手动编辑） | 代理开关与原 host/port 还原为基线；**用户手动新增的例外项保留**；`managed_bypass` 项按快照归属处理；第三方代理未被覆盖 |
| S15 | 已有第三方代理时点「开启」（3.1 起同时检查 bypass） | 拒绝覆盖；原代理与 bypass 逐项不变；`proxy-restore.json` 未生成 |
| S16 | 切到 `custom_direct`，添加 `example.com`，访问 `example.com`、`a.example.com`、`notexample.com` | 前两者直连且无 Basic 注入；`notexample.com` 走代理并正常注入认证、返回 204 并产生 `Capture`；后缀边界匹配生效 |
| S17 | 在直连名单中加入解析到私网 IP 的测试域名，并尝试直连 `127.0.0.1` | 拒绝建立连接，不绕过鉴权、不探测内网；GUI 与日志无凭据泄露 |
| S18 | 在开启状态下切 `bypass_only` ↔ `custom_direct`，增删后缀 | 系统代理不断开；`local_port` 不变（回环转发器未重建）；不需要重新签发密码；`generate_204` 持续 204 |
| S19 | 在 `custom_direct` 下依次执行凭证轮换、吊销、切回贡献模式、退出撤销授权 | 沿用 S12，且还原后 bypass 与开启前逐项一致（无托管项残留、无用户项丢失） |

> S16/S17 涉及的公网直连测试域名以当次可解析的公网域名为准；测试用私网解析域名仅用于本机 hosts/测试 DNS，不得写入结果记录中的真实内网拓扑。

---

## 5. 失败处置与止血

### 5.1 立即止血（任一系统代理异常时）

1. 在 GUI 点「断开系统代理」；若 GUI 不可用，按快照手工还原：
   - macOS：`networksetup -setwebproxy "$SERVICE" Off` / `-setsecurewebproxy "$SERVICE" Off`，按需恢复 `-setproxybypassdomains`；
   - Windows：按 `proxy-restore.json` 的 `original` 写回 `ProxyEnable` / `ProxyServer` / `ProxyOverride` 并调用 `InternetSetOptionW` 刷新。
2. 若 `proxy-restore.json` 指向的 `local_port` 不再属于当前 GUI 进程，说明是其他程序接管，只清理快照，不覆盖对方设置。
3. 保留现场输出后再清理，不要直接删除证据。

### 5.2 常见故障排查

| 现象 | 检查点 | 处理 |
|---|---|---|
| macOS 弹出管理员授权 | `networksetup` 修改系统代理需要本机管理员确认 | 用户决定允许或拒绝；拒绝则保持未开启并给手动配置指引，记录 `BLOCKED` 而非绕过 |
| macOS 活动服务识别不符 | `networksetup -listallnetworkservices` 中 Wi-Fi/有线顺序 | 记录实际服务名；若与客户端选择不一致，作为缺陷记录并附复现步骤 |
| Windows 还原后残留托管 bypass | `ProxyOverride` 是否写回空串/原值 | 阶段 3.1 已修复；若复现，记录 `FAIL` 并附注册表前后值（脱敏） |
| S10/S15 冲突误判 | HTTP/HTTPS 是否分离、Web/Secure 读取是否一致 | 记录实际两个读取输出；不一致时按「被占用」fail-closed 属预期 |
| S9 崩溃后未还原 | 快照 `version`/`pid`/`local_port` 与当前系统代理值 | 核对 `Model::bootstrap()` 是否执行；保留快照与日志 |
| S3 返回 204 但无 `Capture` | ingest 授权集、双摘要、`usage?days=1` 的 UTC 日边界 | 核对网关鉴权与 ingest 日志；跨 UTC 日时按正确日期复查 |
| S16 直连域名仍走代理 | 后缀输入大小写、是否含端口/通配符、是否命中边界 | 按 `RoutingConfig` 校验规则复查输入 |
| S17 私网地址被直连 | 解析结果含私网/回环 IP | 属安全缺陷，立即判 `FAIL` 并停止阶段 3 放行 |

---

## 6. 放行签字与归档

1. 按 `docs/runbooks/g1-consumer-gate-results-template.md` 复制并填写结果记录；证据文件放私密目录 0700，仅在结果表中记录路径。
2. **G1 判定**：A 组 + B 组（S3/S9/S10/S11）全部 PASS → G1 通过；B 组 S12 建议但未做时，在结果表注明「非 G1 必过、待补测」。
3. **阶段 3 判定**：G1 通过后，C 组全部 PASS → 3.1/3.2 真机放行；任一 FAIL → 按 §5 止血、开缺陷单、重跑受影响项。
4. 在 `docs/specs/desktop-consumer-mode-phase3-design.md` §8.1 与 `docs/specs/launch-readiness-checklist.md` 对应条目回填结果记录路径与判定日期（结果正文留在私密目录，不提交含敏感信息的日志）。

---

## 7. 关联文档

- 设计规格：`docs/specs/desktop-consumer-mode-design.md` §7/§10、`docs/specs/desktop-consumer-mode-phase3-design.md` §7/§8
- 数据面脚本：`deploy/iroh-relay/verify-realnode.sh`、`deploy/iroh-relay/wss-fallback.conf.example`
- 上线清单：`docs/specs/launch-readiness-checklist.md` §一
- 结果记录模板：`docs/runbooks/g1-consumer-gate-results-template.md`
