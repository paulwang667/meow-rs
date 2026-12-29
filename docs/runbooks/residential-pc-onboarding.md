# 住宅 PC 接入执行清单（ai4opc.com.cn 灰度）

> 状态（2026-12-25 15:35）：**服务端控制通道与灰度 iroh 网关已就绪，邀请签发/撤销已实测，数据面仍无真实住宅 PC、未开放消费入口**。本文列出完整依赖链、已验证项与待补物理输入。
> 配套：`docs/runbooks/ai4opc-canary-deployment.md`、`docs/runbooks/g1-consumer-gate.md`、`crates/meow-iroh/README.md` §P3。

## 1. 已验证就绪（2026-12-25 15:28）

| 环节 | 验证结果 |
|---|---|
| 云防火墙 TCP 9092 | 公网可达；服务端证书 `CN=cp.ai4opc.com.cn`，`Verify return code: 0 (ok)`；无客户端证书返回 `tlsv13 alert certificate required`（116） |
| `meow-cp-agent` 协议链路 | `sudo -u meow-controller /opt/meow-control/meow-cp-agent -f /etc/meow-controller/agent.json` 输出 `agent connected to controller instance_id=edge-canary-1` |
| 控制面 API（443 反代） | `https://cp.ai4opc.com.cn/console` 200；无 token API 401、admin token 200 |
| 灰度 iroh 网关 | 已启动（`MEOW_IROH_GATEWAY_KEY` 为灰度临时密钥，仅存 0600 `meow.env`），`GET /api/iroh/edges` → `enabled: true`、`admission_enabled: true`、`edge_count: 0`；网关 EndpointId `e3297155…3a7f2`，已填 `self_invite_gateway_id`（预检 PASS） |
| 邀请链路 | 修复计费状态文件只读问题后，`POST /api/v1/billing/invites` 签发 + `POST .../revoke` 撤销均 200，当前无有效邀请 |
| 灰度内核 | `/etc/meow-canary/config.yaml` 保持 `proxies: []`、`MATCH,DIRECT` 回环基线，未开启消费入站 |

## 2. 依赖链与当前断点

```
MEOW_IROH_GATEWAY_KEY (64 hex)
  └─ config.yaml 声明 type: iroh 代理 + relay-urls
       └─ 网关启动 → ensure_bound() → gateway EndpointId (64 hex)
            ├─ billing.experience.self_invite_gateway_id = <gateway EndpointId>
            └─ POST /api/v1/billing/invites 的 bootstrap.gateway_id
                 └─ 住宅 PC: meow iroh-join <invite> --controller https://cp.ai4opc.com.cn --accept
                      └─ 网关 admission-list 放行该 endpoint-id
                           └─ networks.json / edge_owners / grants 生效
                                └─ 住宅 PC: meow iroh-edge --config ~/.meow/edge.json
                                     └─ G1 A/B 组真机验收 → 才能开 edge.ai4opc.com.cn 消费入口
```

灰度已用临时密钥打通至第 6 行（邀请签发可用），但**没有真实住宅 PC 执行 `iroh-join` / `iroh-edge`，也没有真实出口 IP 与归属数据**，因此 `edge_count=0`、`networks.json` 空表、无消费鉴权数据面，`edge.ai4opc.com.cn` 仍保持 BLOCKED。正式生产还需替换灰度临时网关密钥为唯一生产密钥，并在 ≥2 区域自建 relay 后重签邀请。

## 3. 需要你提供的物理输入（缺任一项则停在对应步骤）

1. **正式唯一的 `MEOW_IROH_GATEWAY_KEY`**：64 位小写 hex，网关稳定身份密钥。灰度已用临时随机值打通链路；正式生产须确定唯一密钥并安全保管（变更会导致所有已配 PC 需重新签发，并同步更新 `self_invite_gateway_id`）。
2. **Relay 方案**：灰度是否允许先用公共 n0 relay 验证链路？正式 G1（UP-02/03）要求 ≥2 个不同区域的自建 `iroh-relay`（TLS/ACME + allowlist），以及 UDP/443 阻断环境验证。
3. **住宅 PC 信息**：≥2 台不同家庭网络的 PC（macOS / Windows 各 ≥1），各自的家庭宽带公网出口 IP / ASN（用于填 `networks.json` 与 authenticity 判定），以及设备 owner/subject 标识。
4. **合规与生产放行材料**：官网运营主体 / 统一社会信用代码 / 备案号 / 投诉邮箱与法务复核；匹配内置公钥 `f14119d3…555573` 的 `MEOW_RELEASE_SIGNING_KEY`；`MEOW_BACKUP_PASSPHRASE`；备份恢复演练记录。

## 4. 当前灰度试运行（2026-12-25 15:55 用户拍板）

已定口径：**主体/备案暂缓**（不阻塞灰度联调，但正式对外宣传前仍须补齐）；**relay 暂用官方 n0**（当前 home `https://usw1-1.relay.n0.iroh.link./`）。

官网已提供品牌命名的 macOS arm64 内测包（含桌面控制台 `meow-edge-gui` 与同级后台服务 `meow`，仅做 ad-hoc bundle 签名、无 Apple Developer ID，明确标注仅联调，不作为正式发布）：

- `https://www.ai4opc.com.cn/canary/MewEdge-0.30.0-macos-arm64-canary.dmg`（含 `Applications` 别名与品牌应用图标的标准拖拽布局，已含 7 日贡献趋势线、无边框自绘标题栏、稳定同步指示、框架级滚动条与「邀请好友」社交分享：邀请口令、分享链接、可直接使用的本地离线二维码海报——品牌、三步入网、合规提示、二维码与可读邀请码）— SHA-256 `5381b60e6e8746146e67ebc0f076edbed93938a71397ef6ba9f03f480fcae47f`（同目录 `.sha256`）
- 包内含 GUI + 同级 `meow` 内核
- 服务平台地址：`https://cp.ai4opc.com.cn`（`GET /api/v1/billing/join/terms` 公网 200）
- 打包脚本 `scripts/release/package-gui.sh`：必须同时传 `--binary` 与 `--kernel`；无条件对 `.app` 做 bundle 签名（无 `MEOW_APPLE_IDENTITY` 时 ad-hoc），否则 macOS Gatekeeper 会以「code has no resources but signature indicates they must be present」判定损坏。

用户侧接入步骤：

1. 下载安装内测 `.dmg`，把 MewEdge 拖入「应用程序」。若 macOS 提示「无法验证开发者」，右键 MewEdge → 打开，或执行 `xattr -dr com.apple.quarantine "/Applications/MewEdge.app"` 后双击启动。
2. 粘贴一次性邀请码或完整邀请链接（`https://www.ai4opc.com.cn/join/inv-...`，nginx 已将此路径改写至 `join.html` 并注入社交分享 og 卡片），同意条款完成 `POST /api/v1/billing/join`；邀请码由 admin 通过 `POST /api/v1/billing/invites` 签发并只交付一次，**不写入仓库或结果记录**。已入网满 24 小时的用户也可在客户端「贡献明细 → 邀请好友」按限额自助生成邀请码，通过邀请口令、分享链接或本地离线二维码海报发给朋友（服务端 `GET/POST /api/v1/account/invites`；受邀人获得独立自然人身份，邀请关系写入 `invite_attributions` 仅含哈希）。
3. 入网后客户端生成 `~/.meow/edge.json`（0600）与 `~/.meow/edge.key`，其中包含稳定 EndpointId（64 小写 hex）。把该 EndpointId 提供给运维，由运维调用网关动态准入接口放行（无需改 YAML/重启）：

```bash
curl -fsS -H "Authorization: Bearer <canary-api-secret>" \
  -H "Content-Type: application/json" \
  -X POST http://127.0.0.1:19090/api/iroh/edges/allow \
  -d '{"endpoint_id":"<64-hex-endpoint-id>","label":"home-pc-1"}'
```

4. 启动边缘代理：`meow iroh-edge --config ~/.meow/edge.json`（或用桌面控制台的开启入口）；用 `GET /api/iroh/edges` 核验 `edge_count >= 1` 与 `egress_ip`。

> 注意：这是**贡献侧入网**，用于验证住宅 PC → 官方 relay → 灰度网关链路；消费入口 `edge.ai4opc.com.cn` 仍保持 BLOCKED，消费鉴权/407/Capture/吊销需按 §5 与 `g1-consumer-gate.md` 另行完成。

## 5. 解锁后的执行步骤（灰度）

### 5.1 服务端启动 iroh 网关

- 在 `/etc/meow-canary/meow.env`（0600）写入 `MEOW_IROH_GATEWAY_KEY=<64hex>`，不回显、不提交。
- 在 `/etc/meow-canary/config.yaml` 增加 `type: iroh` 代理，声明 `relay-urls`（明确指定，禁止静默回退公共 n0 fleet）与已授权 PC 的 `endpoint-id` admission-list。
- `systemctl restart meow-canary`，核对日志 `iroh gateway ready for edges`；通过 `GET /api/iroh/edges`（带 secret）取得 gateway EndpointId。

### 5.2 控制面填充与签发邀请

- 将 gateway EndpointId 写入 `controller.json` 的 `billing.experience.self_invite_gateway_id`（须为 64 小写 hex），重启 `meow-controller`。
- 按住宅 PC 的出口 IP/ASN 填充 `/etc/meow-controller/networks.json`（版本 1，CIDR → ASN/kind）；空表按 fail-closed 判为 unknown，不参与 dispatch/credit。
- 通过 `/api/v1/billing/edges`、`/api/v1/billing/risk/identities` 配置 `edge_owners` / `grants`；用 admin token 调用 `POST /api/v1/billing/invites`，`bootstrap.gateway_id` 填上述 EndpointId，一次性邀请码只返回一次。

### 5.3 住宅 PC 侧

```bash
# 在每台住宅 PC 上（使用面向公众的 Let's Encrypt 证书域名，无需自签 CA）
meow iroh-join <invite_code> --controller https://cp.ai4opc.com.cn --accept --install-service
meow iroh-edge-control status
```

`iroh-join` 生成 `~/.meow/edge.key`、`~/.meow/edge.json`（0600）与 per-edge `report_token`；之后按 G1 runbook 记录 UP-01~04 与 S3/S9/S10/S11 真机证据。

## 6. 安全与脱敏红线

- **在 §3 补齐且 G1 通过前，不得开放 `edge.ai4opc.com.cn` 消费入口，也不得另开明文 SOCKS5 端口公网暴露**——无授权同步即为开放代理。
- 9092 在接入 PC 后将来源从「全部 IPv4」收窄到住宅 PC 出口 IP；控制面 `agent_mtls` 与 iroh 数据面是两条不同通道，勿混淆。
- 邀请码、`inv-...`、`MEOW_IROH_GATEWAY_KEY`、`edge.key`、`report_token`、`acc-`/`dev-`/`rfr-` 令牌、家庭宽带公网 IP 均不得写入结果记录、截图或 git 仓库（见 `g1-consumer-gate.md` §0.3）。
