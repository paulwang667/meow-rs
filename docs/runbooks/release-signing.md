# 三平台安装包签名与校验运维指南（P2-1）

适用范围：MewEdge 桌面客户端 macOS / Windows / Linux 发布包，以及随发布产出的 OpenWrt `ipk` / `apk`。签名只覆盖发布产物清单，不代替 macOS 公证与 Windows Authenticode；两者可并存。

## 1. 密钥管理

- 算法：Ed25519（PureEdDSA，直接对规范 JSON 清单字节签名）。
- 生成：`openssl genpkey -algorithm ED25519 -out release.key`，导出公钥 `openssl pkey -in release.key -pubout -out release-public-key.pem`。
- 私钥只作为 GitHub Actions secret `MEOW_RELEASE_SIGNING_KEY` 保存（PEM 全文或文件路径），**不得提交仓库**，不写入日志或工单。
- 客户端内置固定公钥：`meow_common::release_manifest::PINNED_RELEASE_PUBLIC_KEY_HEX`。公钥轮换必须随新版本客户端一起发布，旧客户端继续信任旧公钥并拒绝新签名（fail-closed）。

## 2. 签名与发布

`.github/workflows/release.yml` 在 `v*` 标签发布时执行：

```bash
bash scripts/release/sign-release.sh --dir dist \
  --tag "$RELEASE_TAG" --pubkey-out dist/release-public-key.pem
bash scripts/release/verify-release.sh --dir dist \
  --pubkey dist/release-public-key.pem --tag "$RELEASE_TAG"
```

`sign-release.sh` 产出：

| 文件 | 内容 |
|---|---|
| `release-manifest.json` | 规范 JSON（`sort_keys=True`、紧凑分隔符、结尾单个换行）：`schema`、`tag`、`generated_at`、`files[{name, sha256, size}]` |
| `release-manifest.sig` | 对 `release-manifest.json` 原始字节的 Ed25519 签名，base64 单行 |
| `<artifact>.sha256` | 兼容既有发布流程的逐文件 SHA-256 旁车 |
| `release-public-key.pem` | 仅用于人工/运维核对，客户端不读取 |

未配置 `MEOW_RELEASE_SIGNING_KEY` 时发布任务直接失败，不产出无签名正式包。

## 3. 校验

发布侧与用户侧共用的校验脚本：

```bash
bash scripts/release/verify-release.sh --dir dist \
  --pubkey release-public-key.pem --tag v0.30.0
```

校验顺序（任一失败即非零退出）：

1. `release-manifest.json` 必须是规范 JSON（拒绝重排键、插入空格等编辑）；
2. Ed25519 签名对清单原始字节验签通过；
3. `schema == 1`、`tag` 匹配（若指定）、`files` 非空且按名称升序唯一、摘要为 64 位小写十六进制、路径不含 `..`；
4. 每个列出的产物存在且大小与 SHA-256 一致；
5. 目录中不存在清单未收录的 `.tar.gz` / `.zip` / `.ipk` / `.apk` 产物。

客户端侧 Rust 实现为 `meow_common::release_manifest`（`verify_pinned_manifest`、`verify_artifact`、`verify_release_dir`），固定使用内置公钥。官网 `platform-site/download.html#verify` 提供用户可执行的 OpenSSL/PowerShell 校验步骤与公钥指纹。

## 4. 自动化测试

- `meow-common` 单元测试：`release_manifest::tests::canonical_manifest_signature_verifies_and_artifacts_match`、`rejects_tampered_manifest_wrong_key_and_wrong_tag`、`rejects_unsigned_or_tampered_artifacts_in_directory`。
- `meow-common` 集成测试：`crates/meow-common/tests/release_manifest_e2e.rs`，执行 `sign-release.sh` → `verify-release.sh` → Rust 验签三方互操作，并验证篡改产物被两侧同时拒绝（需 `openssl` 与 `bash`，非 Unix 跳过）。

## 5. 发布前核对

- [ ] `MEOW_RELEASE_SIGNING_KEY` 与客户端内置公钥指纹一致；
- [ ] macOS / Windows / Linux 三平台产物均进入 `release-manifest.json`；
- [ ] `verify-release.sh` 通过且清单、签名、公钥已随 Release 发布；
- [ ] 官网下载页的公钥指纹与当前版本一致。
