# 灰度 meow 实例配置方案（ ubuntu@43.160.212.118 ）

适用范围：在已有生产业务的 `VM-0-11-ubuntu`（Ubuntu 26.04 LTS，2 vCPU / 955 MiB / 39 GiB）上新增**独立隔离的 meow 灰度实例**，用于验证 MewEdge 消费闭环与网关链路，不改动现有 `meow.service`（7890/1053）、`nginx`（80/443）、`gateway.service`、`supply-server.service`、`live-agent-*`、`postgresql@18-main`。

本方案是**灰度部署配置**，不是生产放行。真实 FQDN/TLS、发布签名密钥、64-hex `self_invite_gateway_id`、备份口令、官网主体/备案与 G1 真机验收仍按 `docs/runbooks/production-release-gate.md` 与 `docs/runbooks/g1-consumer-gate.md` 单独完成。

---

## 1. 隔离边界与端口规划

| 资源 | 现有实例（不动） | 灰度实例（新增） | 冲突 |
|---|---|---|---|
| 二进制 | `/opt/meow/meow`（ubuntu 所有） | `/opt/meow-canary/meow`（root:root 0555，复制自 `/opt/meow/meow`） | 无 |
| 配置 | `/etc/meow/config.yaml` | `/etc/meow-canary/config.yaml`（0640 root:meow-canary） | 无 |
| 状态与 spool | 无独立目录 | `/var/lib/meow-canary/`（0750 meow-canary） | 无 |
| systemd 单元 | `meow.service` | `meow-canary.service` | 无 |
| 运行用户 | `ubuntu` | `meow-canary`（系统用户，无登录 shell） | 无 |
| mixed 入站 | `0.0.0.0:7890` | `127.0.0.1:17890` | 无 |
| DNS | `0.0.0.0:1053` | `127.0.0.1:11053` | 无 |
| REST API | 未配置 | `127.0.0.1:19090`（带强 secret） | 无 |
| 计费/控制面 | 无 | 9090 / 9091 / 9092 预留，灰度阶段不占用 | 无 |

**网络暴露策略**：灰度实例所有监听均为 `127.0.0.1`，**不修改 UFW、不新增公网代理端口**。外部真机测试通过 SSH 隧道访问：

```bash
ssh -N -L 17890:127.0.0.1:17890 ubuntu@43.160.212.118
# 然后在本机：curl -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204
```

> 顺带风险提示：现有 `/etc/meow/config.yaml` 为 `bind-address: "0.0.0.0"`、`allow-lan: true`、`rules: [MATCH,DIRECT]`。当前靠 UFW 仅放行 22/80/443 挡住公网，但同网段 `10.3.0.0/22` 可达。本方案不改它；正式生产前建议单独加固现有实例（改回 `127.0.0.1`、关闭 `allow-lan`、加 `lan-allowed-ips` / 静态认证与 systemd hardening）。

---

## 2. 灰度配置 `/etc/meow-canary/config.yaml`

```yaml
# 0600/0640 root:meow-canary；仅回环监听，不替代生产 controller.json
mixed-port: 17890
bind-address: "127.0.0.1"
allow-lan: false
lan-allowed-ips: [127.0.0.1/32, ::1/128]

mode: rule
log-level: info
ipv6: false
tcp-keepalive: true
tcp-idle-timeout: 600
keep-alive-idle: 15
keep-alive-interval: 15

external-controller: 127.0.0.1:19090
# 上线前替换为 32 字节以上高熵随机串（如 openssl rand -hex 32），仅写在本文件中
secret: "REPLACE_WITH_CANARY_CONTROLLER_SECRET"

dns:
  enable: true
  listen: 127.0.0.1:11053
  nameserver:
    - 1.1.1.1
    - 8.8.8.8
  fallback:
    - 8.8.4.4
    - 1.0.0.1

# 灰度阶段无上游代理节点；消费闭环由 MEOW_BILLING_* 注入的授权集 +
# 真实网关节点提供。严禁把未授权的上游节点写进此文件。
proxies: []

rules:
  - MATCH,DIRECT
```

说明：
- `lan-allowed-ips: [127.0.0.1/32, ::1/128]` 与 `allow-lan: false`、`bind-address: "127.0.0.1"` 构成三层入站收敛，拒绝任何非回环来源。注意 `LanAcl` 在 mixed 监听的 accept 循环中对**所有**来源（含回环）执行 allow 匹配，无回环特例，因此不能写 `lan-allowed-ips: []`（那会连本机一起拒绝）。
- `secret` 为 REST API 明文口令字段（配置解析器不支持 env/file 引用），因此文件权限须为 `0640 root:meow-canary` 或 `0600`（若以 root 运行，不推荐），且不得提交仓库或写入工单。
- `strict` 保持默认（规则准入默认严格），不额外开启 `strict: true`，避免灰度阶段被非规则类缺陷中断。
- `rules: [MATCH,DIRECT]` 仅用于本机连通性基线验证；接入消费闭环后由真实网关节点和路由规则替换，且须先通过 `meow -t` 与 S3 验证。

---

## 3. systemd 单元 `/etc/systemd/system/meow-canary.service`

```ini
[Unit]
Description=meow-rs canary gateway instance
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=meow-canary
Group=meow-canary
WorkingDirectory=/var/lib/meow-canary
EnvironmentFile=/etc/meow-canary/meow.env
ExecStart=/opt/meow-canary/meow -f /etc/meow-canary/config.yaml
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/meow-canary
UMask=0077

[Install]
WantedBy=multi-user.target
```

加固点对比：现有 `meow.service` 仅设 `LimitNOFILE=1048576`；灰度单元补齐 `NoNewPrivileges` / `ProtectSystem=strict` / `ProtectHome` / `PrivateTmp` / `UMask=0077`，与 `gateway.service` 对齐；独立低权限用户使二进制与配置不可被 `ubuntu` 篡改。

---

## 4. 环境变量文件 `/etc/meow-canary/meow.env`

**只列键名与取值规则，不写任何真实秘密值。** 环境变量来自 `crates/meow-iroh/src/remote_billing.rs` 的 `BILLING_*_ENV` 常量；`MEOW_BILLING_ENDPOINT` 未设置时 RemoteBillingSink 不装配，灰度实例退化为纯 DIRECT 基线实例。

| 变量 | 灰度取值 | 说明 |
|---|---|---|
| `MEOW_BILLING_ENDPOINT` | `<https://controller-fqdn:9091>`（待填） | 消费闭环必填；未填则不启用远程计费与消费授权同步 |
| `MEOW_BILLING_TOKEN_FILE` | `/etc/meow-canary/secrets/ingest.token`（0600 meow-canary） | 优先用文件而非 `MEOW_BILLING_TOKEN`，避免 secret 出现在进程参数 |
| `MEOW_BILLING_CA_CERT` | `/etc/meow-controller/tls/ca.pem` | HTTPS 校验控制面证书 |
| `MEOW_BILLING_SPOOL` | `/var/lib/meow-canary/billing-spool` | 失败先持久化再重放，避免消费记账丢失 |
| `MEOW_BILLING_FAIL_CLOSED` | `true` | 灰度建议 fail-closed：结算通道异常即拒绝拨号，不产生无计费流量 |
| `MEOW_BILLING_AUTH_FAIL_CLOSED` | `true` | 授权集同步失败即拒绝消费拨号，防止缓存过期放行已吊销凭证 |
| `MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS` | `5000` | 授权集同步间隔（下限 1000 ms） |
| `MEOW_BILLING_WORKERS` | `2` | 小机器限制投递并发，默认 4 |
| `MEOW_BILLING_TIMEOUT_MS` | `5000` | 缩短超时避免小内存机器堆积长连接 |
| `MEOW_BILLING_MAX_SPOOL` | 按磁盘余量设，如 `67108864`（64 MiB） | 防止 spool 撑爆 18 GiB 可用磁盘 |

模板（填写真实值后 `chmod 0640 root:meow-canary`）：

```dotenv
MEOW_BILLING_ENDPOINT=
MEOW_BILLING_TOKEN_FILE=/etc/meow-canary/secrets/ingest.token
MEOW_BILLING_CA_CERT=/etc/meow-controller/tls/ca.pem
MEOW_BILLING_SPOOL=/var/lib/meow-canary/billing-spool
MEOW_BILLING_FAIL_CLOSED=true
MEOW_BILLING_AUTH_FAIL_CLOSED=true
MEOW_BILLING_AUTH_REFRESH_INTERVAL_MS=5000
MEOW_BILLING_WORKERS=2
MEOW_BILLING_TIMEOUT_MS=5000
MEOW_BILLING_MAX_SPOOL=67108864
```

---

## 5. 部署与验证步骤（逐条执行）

```bash
# 1) 一次性准备：独立用户、目录、二进制与配置
sudo useradd --system --no-create-home --shell /usr/sbin/nologin meow-canary
sudo install -d -m 0750 -o root -g meow-canary /etc/meow-canary
sudo install -d -m 0750 -o meow-canary -g meow-canary /var/lib/meow-canary
sudo install -d -m 0755 -o root -g root /opt/meow-canary
sudo install -m 0555 -o root -g root /opt/meow/meow /opt/meow-canary/meow
# 写入 §2 配置并替换 secret，再写入 §4 meow.env（首行须含 HOME=/var/lib/meow-canary）
sudo install -d -m 0700 -o meow-canary -g meow-canary \
  /var/lib/meow-canary/.config /var/lib/meow-canary/.cache
sudo chmod 0640 /etc/meow-canary/config.yaml /etc/meow-canary/meow.env
sudo install -d -m 0700 -o meow-canary -g meow-canary /etc/meow-canary/secrets
sudo install -m 0600 -o meow-canary -g meow-canary \
  /etc/meow-controller/secrets/ingest.token /etc/meow-canary/secrets/ingest.token

# 2) 先做配置校验（失败不启动）
sudo -u meow-canary /opt/meow-canary/meow -f /etc/meow-canary/config.yaml -t

# 3) 启动并检查端口、日志与权限
sudo systemctl daemon-reload
sudo systemctl enable --now meow-canary.service
ss -ltnp | grep -E '17890|11053|19090'
journalctl -u meow-canary -n 30 --no-pager

# 4) 基线连通性：DIRECT 204
curl -x http://127.0.0.1:17890 -fsS --max-time 30 \
  https://www.gstatic.com/generate_204 -o /dev/null -w 'http_code=%{http_code}\n'

# 5) REST API 仅回环且需 secret
curl -fsS -H "Authorization: Bearer <CANARY_SECRET>" \
  http://127.0.0.1:19090/version
```

消费闭环灰度验证（待控制面与真实网关节点就绪后）：

1. 未带代理认证经 `127.0.0.1:17890` 访问 `generate_204` → 应返回 `407` / 拒绝；
2. 用 `proxy_user`/`proxy_pass` 通过回环端口访问 `generate_204` → `204`，`MEOW_BILLING_*` 投递成功，`GET /api/v1/account/usage?days=1` 出现 `Capture` 分录；
3. 吊销凭证后等待 ≤5 秒（授权同步间隔）→ 再次请求被拒，不产生新 `Capture`；
4. 检查 `journalctl -u meow-canary` 与 `~/.meow/consumer-state.json` 无明文 `ps_` 泄露到系统日志。

---

## 6. 回滚与停用

```bash
sudo systemctl disable --now meow-canary.service
sudo systemctl daemon-reload
sudo rm -rf /etc/meow-canary /var/lib/meow-canary \
            /opt/meow-canary /etc/systemd/system/meow-canary.service
sudo userdel meow-canary
```

上述操作**不影响**现有 `meow.service`、`nginx`、`gateway.service`、`supply-server.service`、`live-agent-*`、`postgresql@18-main` 与 UFW 规则。

---

## 7. 与生产放行的衔接

| 灰度阶段已完成 | 生产放行仍需（`production-release-gate.md`） |
|---|---|
| 独立 meow 实例与端口隔离、systemd 加固 | MewEdge 真实 FQDN 与 TLS/mTLS 证书（现有 certbot 证书属其他业务） |
| 回环 + SSH 隧道，零公网代理暴露 | `MEOW_RELEASE_SIGNING_KEY` 匹配内置公钥 `f14119d3…555573` |
| 消费计费 fail-closed 与授权同步验证 | 64-hex `self_invite_gateway_id`、`MEOW_BACKUP_PASSPHRASE` |
| 不触碰现有支付/网关/数据库业务 | 官网 `canonical`/`og:url`、主体/备案/投诉邮箱与法务复核；首个带签名 Release；真实环境备份恢复演练；G1 真机记录 |

另需单独整改的服务器安全项：`PermitRootLogin yes`、`X11Forwarding yes`、22 对 Anywhere 开放、`ubuntu ALL=(ALL) NOPASSWD:ALL`、无 fail2ban；以及现有 `/opt/meow/meow` 属主 `ubuntu` 可写的问题。

---

## 8. 2026-12-25 实际部署与验证记录

### 8.1 实测发现（需写入正式部署步骤）

1. **`HOME` 必须重定向**：`useradd --system --no-create-home` 创建的 `meow-canary` 无 `/home/meow-canary`，而单元启用了 `ProtectHome=true`。首次启动出现 `logbook`、`traffic ledger`、`geodata` 下载与 `meow-cli controllers publish` 的 `Permission denied` 警告。修复方式：`meow.env` 首行加 `HOME=/var/lib/meow-canary`，并预建 `/var/lib/meow-canary/.config`、`/var/lib/meow-canary/.cache`（0700 `meow-canary`）；重启后 `Country.mmdb` 正常下载（7,663,924 bytes），无新增权限错误。
2. **现有二进制版本边界**：`/opt/meow/meow` 为 `v0.30.0`，`strings` 确认**不含** `MEOW_BILLING_*` 环境变量，因此当前灰度实例只能作为**纯 DIRECT 基线实例**，§5 的消费闭环 407 / `Capture` / 吊销验证暂不可执行。需先将当前 HEAD 交叉编译为 `x86_64-unknown-linux-gnu` 并替换 `/opt/meow-canary/meow`（保持 root:root 0555），再启用 §4 计费变量做消费闭环灰度。

### 8.2 验证结果

| 项 | 实测 |
|---|---|
| 配置校验 `meow -t` | `Configuration test passed`（mode=rule, rules=1） |
| 服务状态 | `meow-canary.service` active；加固项 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`UMask=0077`、`ReadWritePaths=/var/lib/meow-canary` |
| 监听 | `127.0.0.1:17890` / `127.0.0.1:11053` / `127.0.0.1:19090`，进程 `meow-canary`，RSS ≈ 19 MiB |
| 文件权限 | `config.yaml` 与 `meow.env` 0640 `root:meow-canary`；二进制 0555 `root:root`；状态目录 0750 `meow-canary` |
| DIRECT 基线 | 服务器本机 `curl -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204` → `204` |
| SSH 隧道基线 | `ssh -N -L 17890:127.0.0.1:17890` 后本机 curl → `204`（0.81s） |
| REST API | 未带认证 `/version` → `401`；带 secret → `200 {"version":"v0.30.0","meta":true}` |
| 隔离性 | UFW 仍仅放行 22/80/443；无新增非回环监听；`meow`、`nginx`、`gateway`、`supply-server`、`postgresql@18-main` 全部 active |
| 消费闭环 407 / Capture / 吊销 | **BLOCKED**：现有 v0.30.0 二进制无 `MEOW_BILLING_*`，控制面 `/etc/meow-controller` 尚未部署 |

未记录、未回显任何 secret 明文；服务当前保持运行，回滚命令见 §6。

### 8.3 新版二进制替换（为生产控制面准备）

- 本机以 `x86_64-unknown-linux-musl` 交叉编译当前 HEAD 的 `meow`、`meow-controller`、`meow-cp-agent` 成功（静态 PIE，需从目标机只读拷贝 `/usr/include/{linux,asm,asm-generic}` 及 `x86_64-linux-gnu/asm` 供 BoringSSL 与 bindgen 使用，并设置 `BINDGEN_EXTRA_CLANG_ARGS="--target=x86_64-unknown-linux-musl --sysroot=<musl-sysroot> -I<headers>"`）。
- 上传至服务器：`/opt/meow-canary/meow` 已替换为新版（旧 `v0.30.0` 备份为 `/opt/meow-canary/meow-v0.30.0`，回滚直接 `install -m 0555 -o root -g root /opt/meow-canary/meow-v0.30.0 /opt/meow-canary/meow && systemctl restart meow-canary`）；`/opt/meow-control/{meow-controller,meow-cp-agent}` 为 0555 `root:root`，尚未启动。
- 新版 `strings /opt/meow-canary/meow` 确认包含完整 `MEOW_BILLING_*`；重启后 `-t` 通过、`/version` 200、DIRECT 204、无错误日志，RSS ≈ 30 MiB。
- 消费闭环 407 / Capture / 吊销仍为 **BLOCKED**：`MEOW_BILLING_ENDPOINT` 未设置、`/etc/meow-controller` 未部署、9092 mTLS 未放行，且正式生产 FQDN/TLS、签名私钥、64-hex gateway id、备份口令、官网主体/备案与 G1 真机记录仍缺。
- 可复现交叉编译已固化为 `scripts/release/cross-build-linux-musl.sh`，外置盘依赖归档位于 `/Volumes/ext-data/meow-cross-deps/`（`linux-headers/`、`linux-headers.tar.gz`、`dependencies.json`）；脚本 `--no-build` 环境检查与 `--out-dir` 全量构建均已端到端验证通过。
