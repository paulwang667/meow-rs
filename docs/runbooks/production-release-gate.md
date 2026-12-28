# 生产放行执行手册（Production Release Gate）

适用范围：`docs/specs/launch-readiness-checklist.md` §八「生产物理放行项」5 条 + 桌面消费模式 G1 真机闸门。
关联脚本：`scripts/release/production-preflight.sh`、`deploy/controller/issue-material.sh`、`scripts/release/sign-release.sh`、`scripts/release/verify-release.sh`、`scripts/release/backup-state.sh`、`scripts/release/restore-state.sh`、`scripts/release/drill-backup-restore.sh`。
关联 runbook：`docs/runbooks/{billing,release-signing,backup-restore,g1-consumer-gate}.md`。

## 1. 当前放行结论

**代码侧已就绪，生产尚未放行（fail-closed）。** 缺失项全部是物理环境与运营输入，不可由代码或 CI 代填：

| 阻塞类别 | 具体缺失 | 谁提供 |
|---|---|---|
| 生产域名与 TLS | 真实 FQDN、对应 TLS/mTLS 证书与 CA（本机 `deploy/controller/local/` 仅是自签灰度材料） | 运维 / 域名与证书负责人 |
| 消费网关身份 | 真实 64-hex `self_invite_gateway_id`（自助邀请网关 edge id） | 运维，从网关 `iroh-edge-id` 获取 |
| 发布签名私钥 | `MEOW_RELEASE_SIGNING_KEY` 必须与客户端内置公钥 `f14119d33a3d454b2bf7714c8749fd1779fb0aa58bf132c414e60bfccf555573` 对应；本机与当前会话**未见该私钥** | 发布密钥保管人（GitHub Actions secret） |
| 备份加密口令 | `MEOW_BACKUP_PASSPHRASE` 未设置 | 运维（与发布签名密钥分开保管） |
| 官网合规 | 各页 `canonical`/`og:url` 绝对地址；`terms.html` 第 10 节运营主体、统一社会信用代码/备案、客服与投诉邮箱；法务复核 | 运营 + 法务 |
| 真机验收 | G1（A 组 UP-01~04 + B 组 S3/S9/S10/S11）与阶段 3 放行（C 组 S13~S19）真机记录 | 真机执行人 |
| 演练与首个 Release | 真实环境备份恢复演练记录、首个带签名 Release 与验签输出 | 运维 / 发布负责人 |

> **发布签名密钥硬约束**：客户端 `meow_common::release_manifest::PINNED_RELEASE_PUBLIC_KEY_HEX` 固定为 `f14119d3…555573`。不能临时另生成一把 Ed25519 密钥充当生产签名密钥——已发布客户端会验签失败并拒绝更新。若确实需要换钥，必须让新公钥随新版本客户端一起发布，旧客户端按 fail-closed 拒绝新包（见 `docs/runbooks/release-signing.md` §1）。

---

## 2. 一键预检（fail-closed）

在生产主机上备齐物理输入后运行；脚本**只输出状态与原因，不打印任何密钥、令牌或口令值**，任一 `FAIL` 或 `BLOCKED` 即退出码 1。

```bash
MEOW_RELEASE_SIGNING_KEY=<PEM 全文或 0600 文件路径> \
MEOW_BACKUP_PASSPHRASE=<高熵口令> \
MEOW_CP_ADMIN_TOKEN=<...> MEOW_CP_BILLING_INGEST_TOKEN=<...> \
MEOW_CP_BILLING_HMAC_SECRET=<...> \
bash scripts/release/production-preflight.sh \
  --controller-config /etc/meow-controller/controller.json \
  --fqdn cp.<生产域名> \
  --site-dir platform-site \
  --dist-dir dist --release-tag vX.Y.Z --pubkey dist/release-public-key.pem \
  --g1-results /secure/evidence/g1-gate-results.md \
  --drill-log /secure/evidence/drill-backup-restore.log
```

检查清单（`[PASS]` / `[FAIL]` / `[BLOCKED]`，`BLOCKED`/`FAIL` 均不放行）：

| 检查 ID | 判定内容 |
|---|---|
| `HTTPS_CERT` / `HTTPS_KEY` / `MTLS_CA` / `MTLS_CERT` / `MTLS_KEY` | 文件存在且权限 0600 |
| `TLS_SAN` | HTTPS 证书含 `--fqdn` SAN、mTLS 证书含 `agent_mtls.server_name` SAN，均未过期 |
| `CONFIG_PLACEHOLDER` | 配置无 `*.example` / `REPLACE_WITH` / `待填写` |
| `SELF_INVITE_GATEWAY_ID` | 真实 64-hex 网关 edge id（非全 0） |
| `PORTAL_ENDPOINT` | 消费入口指向正式域名 |
| `SECRET_FILES` / `SECRET_ENVS` | 配置中所有 `file` 引用为 0600；所有 `env` 引用已设置 |
| `RELEASE_SIGNING_KEY` | Ed25519 私钥公钥 raw hex 与客户端内置公钥一致 |
| `BACKUP_PASSPHRASE` | 备份加密口令已设置 |
| `SITE_METADATA` | 官网各页 `canonical`/`og:url` 且无 `*.example`；`terms.html` 第 10 节无占位 |
| `SIGNED_RELEASE` | `verify-release.sh` 通过（清单规范 JSON、签名、摘要、无未收录产物） |
| `BACKUP_DRILL` | 演练归档含 `DRILL OK` |
| `G1_GATE` | G1 结果记录判定为 `PASS` |

---

## 3. 逐项执行顺序

### 3.1 生产 FQDN 与 TLS/mTLS 材料

```bash
bash deploy/controller/issue-material.sh \
  --server-name cp.<生产域名> \
  --out-dir /etc/meow-controller
```

- 产物：ECDSA P-256 根 CA、`server.pem`/`server.key`（`serverAuth` + SAN）、`agent.pem`/`agent.key`（`clientAuth`）、0600 的 admin/viewer/controller/agent/ingest token，以及填好绝对路径的 `controller.json`/`agent.json`。
- 核对：`openssl x509 -in /etc/meow-controller/tls/server.pem -noout -ext subjectAltName` 必须包含生产 FQDN；目录 0700、私钥与 token 0600。
- 已有 CA 时重签 leaf 用 `--force`（保留 CA）；轮换根 CA 用 `--rotate-ca --force`。

### 3.2 生产配置与消费网关身份

以 `deploy/controller/production.json.example` 为模板生成 `/etc/meow-controller/controller.json`：

1. 替换所有 `*.example` 为真实域名：`agent_mtls.server_name`、`billing.consumption.portal_endpoint`（客户端连接入口）以及官网/反代相关域名。
2. 从真实网关取 64-hex EndpointId 填入 `billing.experience.self_invite_gateway_id`；未替换时启动校验 fail-closed 拒绝启动。
3. 按生产规模配置 `billing.authenticity.network_table_file`（`/etc/meow-controller/networks.json`，由运维按 ASN/BGP 数据维护）、`billing.edge_owners`（bootstrap）、`billing.grants`、`edge_owners` 授权与 `risk` 限额。
4. 启动 `meow-controller --config /etc/meow-controller/controller.json` 与 `meow-cp-agent --config /etc/meow-controller/agent.json`；确认 HTTPS 与强制客户端证书 mTLS 生效（BoringSSL，详见 `launch-readiness-checklist.md` SEC-04）。

### 3.3 发布签名密钥与首个带签名 Release

1. 在 GitHub Actions secrets 配置 `MEOW_RELEASE_SIGNING_KEY`，并确认其公钥 raw hex 等于 `f14119d33a3d454b2bf7714c8749fd1779fb0aa58bf132c414e60bfccf555573`（用 `production-preflight.sh` 的 `RELEASE_SIGNING_KEY` 项核对）。
2. 产出 macOS / Windows / Linux 三平台包及 OpenWrt `ipk`/`apk` 到 `dist/`，执行：

```bash
bash scripts/release/sign-release.sh --dir dist \
  --tag "$RELEASE_TAG" --pubkey-out dist/release-public-key.pem
bash scripts/release/verify-release.sh --dir dist \
  --pubkey dist/release-public-key.pem --tag "$RELEASE_TAG"
```

3. 随 Release 发布 `release-manifest.json`、`release-manifest.sig`、`release-public-key.pem` 与逐文件 `.sha256`；未配置签名密钥时发布任务直接失败，不得产出无签名正式包。
4. 核对官网 `platform-site/download.html#verify` 的公钥指纹与当前版本一致。

### 3.4 备份加密口令与真实环境备份恢复演练

```bash
export MEOW_BACKUP_PASSPHRASE=<高熵口令>   # 与发布签名密钥分开保管
bash scripts/release/drill-backup-restore.sh | tee /secure/evidence/drill-backup-restore.log

# 真实停写窗口演练
bash scripts/release/backup-state.sh \
  --state-dir /var/lib/meow-controller/billing \
  --out /secure/backups/meow-billing-<date>.tar.gz.enc \
  --passphrase-env MEOW_BACKUP_PASSPHRASE
bash scripts/release/restore-state.sh \
  --archive /secure/backups/meow-billing-<date>.tar.gz.enc \
  --passphrase-env MEOW_BACKUP_PASSPHRASE --verify-only
bash scripts/release/restore-state.sh \
  --archive /secure/backups/meow-billing-<date>.tar.gz.enc \
  --passphrase-env MEOW_BACKUP_PASSPHRASE \
  --apply-to /var/lib/meow-controller/billing-restore
```

真实恢复后启动控制器观察 WAL 回放、`GET /api/v1/billing/reports/daily` 与 `/api/v1/billing/reconcile`，确认无账本漂移后再切换流量；演练输出归档需含 `DRILL OK`。详见 `docs/runbooks/backup-restore.md`。

### 3.5 官网合规与法务复核

- 在 `platform-site/{index,download,join,terms}.html` 的 `<head>` 补 `canonical` 与 `og:url` 绝对地址（当前刻意未硬编码域名，见 `platform-site/README.md`）。
- 替换 `terms.html` 第 10 节的运营主体、统一社会信用代码/备案信息、客服与投诉邮箱（当前为「待填写」与 `support@miaonode.example`），完成法务复核并留存复核记录。
- 积分仅站内闭环，不提现、不交易；官网与客户端文案口径保持一致（不承诺匿名/解锁）。

### 3.6 G1 真机闸门

按 `docs/runbooks/g1-consumer-gate.md` 执行 A 组（UP-01~04）+ B 组（S3/S9/S10/S11），按 `docs/runbooks/g1-consumer-gate-results-template.md` 脱敏填写并留档；G1 判定为 PASS 后方可放行阶段 3 真机（C 组 S13~S19）。

---

## 4. 放行判定与签字

| 判定项 | 结论 | 依据 / 归档路径 |
|---|---|---|
| `production-preflight.sh` 汇总 | `[PASS / NOT PASSED]` | `[待填：PASS=… FAIL=… BLOCKED=… + 输出归档路径]` |
| 生产 FQDN / TLS / mTLS / secret | `[PASS / FAIL]` | `[待填]` |
| 首个带签名 Release | `[PASS / FAIL]` | `[待填：tag + 清单路径]` |
| 真实环境备份恢复演练 | `[PASS / FAIL]` | `[待填：DRILL OK 归档路径]` |
| 官网合规与法务复核 | `[PASS / FAIL]` | `[待填：复核人 + 日期]` |
| G1 真机闸门 | `[PASS / FAIL]` | `[待填：结果记录路径]` |
| **最终生产放行** | `[放行 / 不放行]` | `[待填]` |

- 运维签字 / 日期：`[待填]`
- 发布负责人签字 / 日期：`[待填]`
- 法务复核签字 / 日期：`[待填]`

放行后回填 `docs/specs/launch-readiness-checklist.md` §八「生产物理放行项」5 条勾选状态，仅填结论与证据路径，不粘贴含敏感信息的日志。

---

## 5. 本机已完成的验证（非生产放行证据）

- `bash scripts/release/drill-backup-restore.sh`：通过，输出 `DRILL OK: backup, encrypted backup, restore, --force rollback, tamper rejection and 0600 guard`。
- `bash scripts/release/production-preflight.sh --controller-config deploy/controller/production.json.example --fqdn cp.miaonode.example --site-dir platform-site`：按预期 fail-closed，输出 `PASS=0 FAIL=12 BLOCKED=5`，准确指出证书/占位/64-hex gateway id/secret/官网元数据/签名密钥/备份口令/演练/G1 记录缺失。
- 生产物理执行与真机验收**均未在本次完成**，需按 §2–§4 在目标环境执行并签字。
