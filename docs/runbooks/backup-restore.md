# 控制器状态备份与恢复演练（P2-2）

适用范围：`meow-controller` `billing.wal_dir` 下的 WAL 与 0600 JSON 状态快照。积分仅站内闭环，不涉现金结算；备份文件属于敏感数据，必须按 0600 权限与加密存储管理。

## 1. 状态文件清单

| 文件 | 内容 | 权限 |
|---|---|---|
| `ledger.wal` | 双分录账本 WAL（必需，缺失则备份失败） | 0600 |
| `accounts.json` | 自然人账号、设备凭证、消费凭证、通知、公告、自助邀请 | 0600 |
| `ownership.json` | 边缘归属与协议接受记录 | 0600 |
| `identities.json` | 身份图谱关联 | 0600 |
| `rates.json` | 费率卡与系数版本 | 0600 |
| `authenticity.json` | 边缘真实性策略与状态 | 0600 |
| `invites.json` | 平台邀请码与用途计数 | 0600 |

目录须为 0700，文件须为 0600；任一核心文件权限不符即拒绝备份（防止把过宽权限的敏感快照带入归档）。`--extra` 可追加 TLS 私钥等其他 0600 文件，但不得把私钥提交代码仓库。

## 2. 备份

```bash
# 停写窗口：先停控制器或确认无 ingest/写请求，再执行。
bash scripts/release/backup-state.sh \
  --state-dir /var/lib/meow/billing \
  --out /secure/backups/meow-billing-2026-12-24.tar.gz.enc \
  --passphrase-env MEOW_BACKUP_PASSPHRASE
```

实现要点：

- 复制到 0700 暂存目录，逐文件校验 0600 权限并生成规范 `backup-manifest.json`（`schema`、`kind`、`created_at`、`files[{name, sha256, size, mode}]`）与 `SHA256SUMS`；
- 打包为 `tar.gz`（0600），原子写入目标目录（临时文件 + `chmod 600` + `mv`）；
- 设置 `MEOW_BACKUP_PASSPHRASE` 时启用加密：`MEOW-BACKUP-1 <HMAC-SHA256>` 头 + AES-256-CBC（PBKDF2-HMAC-SHA256，200000 次迭代）密文；恢复前先验 HMAC 再解密（encrypt-then-MAC）。口令需高熵并单独保管。

## 3. 校验与恢复

```bash
# 只校验归档完整性，不写入业务目录
bash scripts/release/restore-state.sh \
  --archive /secure/backups/meow-billing-2026-12-24.tar.gz.enc \
  --passphrase-env MEOW_BACKUP_PASSPHRASE --verify-only

# 恢复到新的空目录（存在同名文件时默认拒绝，需显式 --force）
bash scripts/release/restore-state.sh \
  --archive /secure/backups/meow-billing-2026-12-24.tar.gz.enc \
  --passphrase-env MEOW_BACKUP_PASSPHRASE \
  --apply-to /var/lib/meow/billing-restore
```

恢复流程先验规范清单、SHA256SUMS、每文件 SHA-256 / 大小 / 0600 权限；写入时先把现有同名文件复制到 `<state-dir>/.rollback-<UTC时间戳>/`（0700），再以临时文件 + `chmod 600` + `mv` 原子替换。校验失败在任何写入之前退出。

## 4. 演练

```bash
bash scripts/release/drill-backup-restore.sh
```

演练在临时目录用合成 WAL 与 0600 JSON 文件覆盖 5 项：

1. 明文备份并 `--verify-only` 校验；
2. 加密备份 → 解密恢复 → 逐文件字节与 0600 权限一致；
3. 目标已有文件时拒绝覆盖，`--force` 才替换并生成回滚副本；
4. 篡改归档内容被校验拒绝；
5. 源文件权限为 0644 时备份被拒绝。

建议上线前与每季度执行一次演练，并把演练输出归档到运维记录。真实恢复后应启动控制器观察 WAL 回放、`GET /api/v1/billing/reports/daily` 与 `/api/v1/billing/reconcile` 结果，确认无账本漂移后再切换流量。

## 5. 注意事项

- 备份与恢复期间不得有并发写入；WAL 是追加写，快照期间写入会造成撕裂。
- 归档与回滚目录均含敏感状态，过期后按安全流程销毁，不得上传公开对象存储或提交仓库。
- `MEOW_BACKUP_PASSPHRASE` 与 `MEOW_RELEASE_SIGNING_KEY` 是不同密钥，分别管理。
- 该工具覆盖控制面账本/账号状态；TLS 材料在 `deploy/controller/local/`，如需一并备份请通过 `--extra` 显式加入并加密。
