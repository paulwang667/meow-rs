# ai4opc.com.cn 灰度部署实测记录（2026-12-25）

> **2026-12-30 更新**　当前控制器、网关、桌面安装包和移动门户实测结果见 [M1 灰度验收记录](m1-mobile-canary.md)。下文保留首次部署时的版本与拓扑。

> 目标主机：`ubuntu@43.160.212.118`（Ubuntu 26.04 LTS，2 vCPU / 955 MiB）。
> 口径：**这是灰度联调部署，不是正式生产放行**。所有密钥与令牌仅留在服务器 0600 文件中，本文档不记录任何 secret 明文。

## 1. 域名与证书

DNS 侧已有 `www` 与 `*` 泛域名 A 记录指向 `43.160.212.118`（裸域 `ai4opc.com.cn` 无 A 记录）。按「对外域名避免 `proxy` 等敏感词」口径，实际使用：

| 用途 | FQDN | 证书 | 接入 |
|---|---|---|---|
| 官网 | `www.ai4opc.com.cn` | Let's Encrypt（certbot HTTP-01 webroot，有效期至 2027-03-25） | nginx 443 静态站 `/var/www/meow-site` |
| 控制面 | `cp.ai4opc.com.cn` | Let's Encrypt（同上）+ 回环段自签 CA 校验 | nginx 443 反代 `127.0.0.1:9091`；API/mTLS 亦监听 9091/9092 |
| 消费入口 | `edge.ai4opc.com.cn` | 未配置 | **保持未启用**，见 §5 |
| mTLS agent | `cp.ai4opc.com.cn:9092` | 自签 CA（`CN=meow-control-plane-ca`，SAN 含 `cp.ai4opc.com.cn`） | 控制面直连，客户端证书强制校验 |

nginx 新增独立站点 `/etc/nginx/sites-available/meow-site`（软链至 `sites-enabled`），只匹配精确 `server_name`，不改动原有 `pay.ai4opc.com.cn`、`live-agent-test.ai4opc.com.cn` 等站点及 `default_server`（80/443 均 `return 444`，可防泛解析误落）。变更前已备份 `/root/nginx-backup-20261225-150544.tar.gz`。

## 2. 已部署组件

| 组件 | 路径 / 单元 | 权限 |
|---|---|---|
| 官网静态文件 | `/var/www/meow-site/{index,download,join,terms}.html,styles.css,site.js,favicon.svg` | `www-data:www-data 0644` |
| ACME webroot | `/var/www/certbot/.well-known/acme-challenge` | `www-data:www-data 0755` |
| 控制面材料 | `/etc/meow-controller/`（CA、server/agent leaf、controller.json、agent.json、networks.json、secrets/） | `meow-controller:meow-controller`，目录 `0700`、文件 `0600` |
| 控制面二进制 | `/opt/meow-control/{meow-controller,meow-cp-agent}` | `root:root 0555` |
| 控制面单元 | `/etc/systemd/system/meow-controller.service` | `root:root 0644`，`NoNewPrivileges`/`ProtectSystem=strict`/`ProtectHome`/`PrivateTmp`/`UMask=0077` |
| nginx 校验用 CA 公钥 | `/etc/nginx/meow-controller-ca.pem` | `root:root 0644`（仅公钥） |
| 灰度内核 | `/opt/meow-canary/meow`、`/etc/meow-canary/{config.yaml,meow.env}`、`/var/lib/meow-canary` | 保持 §隔离口径，仅回环 17890/11053/19090 |

控制面 `controller.json` 已启用 `billing.enabled=true`、`wal_dir=/var/lib/meow-controller/billing`、`account.hmac_secret` 与 `ingest_token` 均走 0600 文件引用；`consumption.portal_endpoint=edge.ai4opc.com.cn`、`portal_port=443` 为规划值；`experience.self_invite_gateway_id` 已填灰度网关 EndpointId `e32971551bd9ec1e9a9f9f5481da4d8a95c8fe0fe00f125d5766063d7df3a7f2`（**灰度临时密钥，正式生产须替换**）。

灰度内核已于 2026-12-25 15:32 启用 iroh 网关：`MEOW_IROH_GATEWAY_KEY`（临时随机 64-hex，仅存 0600 `meow.env`）、`MEOW_IROH_EDGE_TOKEN`、占位 admission edge `40a800…c262`（密钥存 `/var/lib/meow-canary/canary-edge.key`），relay 为 `RelayMode::Default`（实际 home `https://usw1-1.relay.n0.iroh.link./`）；`GET /api/iroh/edges` 返回 `enabled: true`、`admission_enabled: true`、`edge_count: 0`。**未开放任何消费入站**，无住宅 PC 接入。

UFW 已放行 `9091/tcp`、`9092/tcp`（含 v6）。

## 3. 验证结果

- 官网：`http://www.ai4opc.com.cn/` → 301；`https://www.ai4opc.com.cn/` 及 6 个静态资源全部 200；TLS SAN=`www.ai4opc.com.cn`。
- 控制面：`https://cp.ai4opc.com.cn/console` → 200（公网 Let's Encrypt 证书）；`https://127.0.0.1:9091/console` 用自签 CA 校验 → 200；`/api/v1/billing/metrics/prometheus` 与 `/api/v1/alerts` 无 token → 401、带 admin token → 200；`/console` 公网无 token API 请求同样返回 401。
- mTLS 9092：云防火墙放行 TCP 9092 后，从公网不带客户端证书握手被 `tlsv13 alert certificate required`（116）拒绝；带 CA 公钥校验服务端证书 `Verify return code: 0 (ok)`、TLSv1.3。协议层实测 `sudo -u meow-controller /opt/meow-control/meow-cp-agent -f /etc/meow-controller/agent.json` 输出 `agent connected to controller instance_id=edge-canary-1`。
- 邀请接口：`GET /api/v1/billing/invites` 返回 200；曾因 `controller.json` 把 5 个计费状态文件放在 `/etc/meow-controller/billing/`（systemd `ProtectSystem=strict` 只读）导致 `POST /invites` 报 `onboarding_storage_error`。已迁至 `/var/lib/meow-controller/billing/` 并同步修复 `deploy/controller/issue-material.sh`（新增 `--billing-state-dir`）；实测 `POST /invites` 签发 + `POST .../revoke` 撤销均 200，无有效邀请残留。
- 生产预检（`scripts/release/production-preflight.sh` 对服务器实际配置/站点）：`PASS=11 FAIL=1 BLOCKED=5`，FAIL 仅剩 `SITE_METADATA`（`terms.html` 第 10 节主体/备案/投诉邮箱占位），BLOCKED 为签名密钥、备份口令、签名 Release、备份恢复演练与 G1 真机记录；详见 [residential-pc-onboarding.md](residential-pc-onboarding.md)。
- 既有站点：`pay.ai4opc.com.cn` 200、`pay.yongge.ltd` 200；`meow-controller`、`meow-canary`、`nginx`、`gateway`、`supply-server`、`postgresql@18-main` 全部 active；原 `meow.service` 保持停止（用户此前要求）；可用内存约 690 MiB。

## 4. 云安全组

从本机与服务器实测，`43.160.212.118:9091` 与 `:9092` 起初被**云安全组**阻断（UFW 已放行但公网不可达）。控制台与 API 已通过 nginx 443 反代规避 9091 的外部放行需求。

2026-12-25 15:23 已在云防火墙控制台放行 `TCP 9092`（全部 IPv4 地址），公网验证通过：

- `43.160.212.118:9092` TCP 可达，TLSv1.3，服务端证书 `CN=cp.ai4opc.com.cn`，用 `/etc/nginx/meow-controller-ca.pem` 校验 `Verify return code: 0 (ok)`。
- 不带客户端证书时服务端返回 `tlsv13 alert certificate required`（alert 116），mTLS 强制校验生效，未成为开放入口。
- 9091 仍保持云安全组阻断，仅由 nginx 443 反代访问；后续接入住宅 agent 时建议将 9092 来源收窄到 agent 出口 IP。

## 5. 消费入口为何仍保持 BLOCKED

> 2026-12-25 15:55 用户拍板：**主体/备案暂缓**，**relay 暂用官方 n0**。官网已在 `download.html` 提供品牌命名的 macOS arm64 内测包（`canary/MewEdge-0.30.0-macos-arm64-canary.dmg`，SHA-256 `5381b60e…e47f`（已落地简化文案、图标化界面、品牌应用图标与 dmg 卷图标、星座插画/环境光、7 日贡献趋势线、无边框自绘标题栏与原生规格锐利交通灯、稳定同步指示与框架级滚动条、官网降门槛改稿与客户端预置服务平台地址、官网「如何获得邀请码」说明与 `/join/<code>` 落地页、社交分享邀请口令/可直接使用的二维码海报与完整 1200×630 动态 og 分享卡片及独立受邀身份归因；控制面已同步开放 `invites:read` / `invites:write` 设备会话作用域），含 GUI + 同级 `meow` 内核，仅 ad-hoc bundle 签名、无 Apple Developer ID，明确标注仅联调），服务平台 `https://cp.ai4opc.com.cn`，邀请签发与网关动态准入已就绪，供住宅 PC 贡献侧入网联调（见 `residential-pc-onboarding.md` §4）。下文关于 `edge.ai4opc.com.cn` 消费入口的 BLOCKED 口径不变。

`edge.ai4opc.com.cn` 已解析到本机，但**没有配置任何服务**，default_server 返回 444 拒绝。原因：

1. 消费入站是 SOCKS5（`clash_template` 为 `type: socks5`，默认 `portal_port=443`），而 443 已被 nginx 占用；若另开明文 SOCKS5 端口暴露公网，必须先启用消费鉴权，否则会成为开放代理。
2. `meow-app` 仅在配置声明 `type: iroh` 代理、创建住宅边缘池 gateway 后才调用 `install_remote_billing_from_env()` 安装计费 sink 与授权同步。当前无 ≥2 台家庭住宅 PC、无真实 EndpointId/token，因此 `MEOW_BILLING_*` 即使写入环境变量也不会生效（实测未认证请求仍 204，已把变量恢复为注释，保持回环 DIRECT 基线）。
3. 真实 64-hex `self_invite_gateway_id`、填充后的 `networks.json` 均未提供。

因此 **407 未认证拒绝 / `Capture` 结算 / 吊销收敛 / G1 真机** 仍为 BLOCKED，需先补齐住宅边缘节点与生产物理输入，再按 `g1-consumer-gate.md` 与 `production-release-gate.md` 推进。

## 6. 合规与放行提醒

- 官网已公网可访问，各页 `canonical`/`og:url` 已补为 `https://www.ai4opc.com.cn/...`；但 `terms.html` 第 10 节的**运营主体、统一社会信用代码/备案信息、客服与投诉邮箱**仍为「待填写」。在补齐并由法务复核前，不应对外宣传或视为合规上线。
- 正式生产放行所需的 `MEOW_RELEASE_SIGNING_KEY`（须匹配客户端内置公钥 `f14119d3…555573`）、`MEOW_BACKUP_PASSPHRASE`、备份恢复演练、G1 真机记录、主机扩容/SSH 加固仍未完成；`scripts/release/production-preflight.sh` 仍会判定 `GATE: NOT PASSED`。

## 7. 回滚

```bash
# 停用新增站点与控制面（不影响既有业务）
sudo rm -f /etc/nginx/sites-enabled/meow-site
sudo nginx -t && sudo systemctl reload nginx
sudo systemctl disable --now meow-controller.service
# 如需恢复 nginx 原始配置
sudo tar -xzf /root/nginx-backup-20261225-150544.tar.gz -C /etc
```
