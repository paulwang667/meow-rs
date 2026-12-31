# C0 异网协同、断线与常驻目录恢复

2026-12-31 UTC · P3 基线 `6cd0b39a` · [P1 正式账户与部署](iroh-p1-directory.md) · [重启与收件分区](iroh-durable-collaboration.md)

## 使用范围

两端从[协同门户](https://cp.ai4opc.com.cn/portal/collab)分别获取一次性关联码，核对设备指纹并完成互信。选择对方后，双方都要勾选「跨网络 · 仅用 iroh 中继」。看到「已验证 iroh 中继」后再传输。仍需分别打开接收权限和桌面缩略图执行权限。Android 保持前台和可用 Wi-Fi。没有选择中继时仍走原局域网路径，手工设备码不可开中继。

试验使用 iroh 官方 n0 亚太中继。双方主动连接固定中继，禁用该会话的 IP 直连传输，同时原局域网监听器不接收此会话。每次连接核对对端身份并检查实际路径。中继可观察连接地址和流量特征。只用合成文件，未引入 WebRTC，未开启公众任务分发、地区调度或积分。单中继不可达时不会静默改用其他中继。

## 故障行为

- 临时网络错误或目录 5xx 允许同步重试两次，整体上限 13 秒。认证拒绝立即解除关联，不能无限沿用旧授权。长时间断网、凭据失效、手机换网触发原有保护时，重新打开面板并关联，再选择相同文件。没有承诺跨 Wi-Fi 切换保持会话。
- 仅文件分块请求可自动重试。单次尝试上限 20 秒，最多重试三次，先查询接收方已校验的偏移。若上次写入成功、回执丢失则跳过该块。摘要或位置不一致、对端拒绝均不盲目重发。任务提交、取消不自动重放。
- 目录将已兑换的在线租约放在 /run/meow-collab/leases.json，运行目录为 tmpfs，文件权限 0600。包含授权摘要、账户和设备在线信息，不含明文令牌或文件内容。只在短时服务重启时保留，按剩余有效期恢复，重新检查账户范围、条款及登录会话。有效期 20 秒，每 5 秒清除过期条目。未兑换关联码不恢复。正常停止或主机重启需重新关联。

## 复验

先按[正式账户验收](iroh-p1-directory.md)准备经过授权的 Mac 与红米专用试验包。两端使用不同 Wi-Fi 子网。USB 仅映射该应用的 WebView，未使用 ADB reverse 传输业务数据。按实际情况配置 COLLAB_SERIAL、COLLAB_WEBVIEW、COLLAB_WIFI、CHROME_BIN 和 Playwright。目录使用指定 P1 正式账户。不要同时设置 COLLAB_FIXTURE 或 COLLAB_PILOT_PORT。

```sh
cargo test --locked -p meow-collab
cargo test --locked -p meow-billing --features collab-directory --lib pilot_is_owner_scoped
cargo test --locked -p meow-controller --features collab-directory --test e2e_accounts
# 下列命令仅在获准的公网试验中执行
cargo test --locked -p meow-collab --lib relay_only_roundtrip -- --ignored
cargo build --locked -p meow-collab --features trial-interruption
export COLLAB_BIN="${CARGO_TARGET_DIR:-target}/debug/meow-collab"
COLLAB_P1=paired-owner COLLAB_RESTART=1 COLLAB_RELAY=1 COLLAB_DROP_ONCE=yes \
  node scripts/check-iroh-panel.cjs
```

本轮 Mac 独立测试构建同时指定 trial-interruption 和 COLLAB_DROP_ONCE=yes，发送特定长度合成文件的第二块时只写一半并主动关闭该条 QUIC 连接。正常构建不含此故障。复验后重新构建默认二进制。独立脚本不会自行重启服务。若同时设置 COLLAB_AFTER_RESTART 指向本次私有目录中尚不存在的标记文件，脚本在双方路径验证后等待最多 105 秒。只有确认恰好为本轮两条租约后，才单独执行 `systemctl restart meow-collab-directory`，确认 PID 已变、两条租约保留，再创建标记。脚本继续确认双端会话标识未变、任务和文件可用。该分支沿用独立测试配置目录，未强制结束手机客户端。

## 现场记录

| 范围 | 结果 |
|---|---|
| 物理异网 | 红米 22101317C 经 USB 调试从原 Wi-Fi 换至第二个 Wi-Fi，Mac 保持原网络。两端位于不同 IPv4 子网。双方实际验证 iroh relay 路径，协同端点未绑定直接 IP 传输。未验证两个独立运营商或跨国出口 |
| 常驻服务 | P1 仅替换独立协同服务及其单元。重启前后均为两条活动租约，进程 PID 从 1436136 变为 1436988。双端会话保持，随后任务与手机上传完成。计时输出异常，未据此给出重启时延 |
| 任务与文件 | 红米提交合成图片，Mac 执行，红米预览宽度 320。手机向 Mac 发送 49,152 字节并比对通过。Mac 反向发送 2,097,187 字节，确认 262,144 字节后中断，复测自动重试一次，接收端逐字节校验通过，一份成品，零临时分块 |
| 异常与清理 | 首轮反向传输未取得完整校验，注销失败覆盖了原始错误，不能确定该轮失败根因。按试验公钥确认唯一残留授权，在零在线租约时单独停启目录清理。用正式会话接口按创建时间定位并撤销残留会话。补充逐块日志及注销核验后重新联调通过。复测结束，试验账号会话已注销，互信与租约均为零，USB 映射和试验包已移除 |
| 观察范围 | 09:47 UTC，P1 控制器与影子观察进程 PID 均未变化，输入新鲜，v1 与 WAL 未变。地区调度、积分结算保持关闭。M4 持续 15,786 秒，完成 1,746 次校验，七日观察未结束 |

本轮覆盖短时断连和重启。未实测连续限速、不同丢包率、长时间公网故障、手机切换网络时的无缝迁移、系统整机重启及多中继故障切换。两次异网联调分别提供服务重启和反向断点恢复证据。

## 部署版本与回退

沿用原独立服务构建路径。单元增加 `RuntimeDirectoryPreserve=restart`，其余挂载、权限和 Nginx 路由不变。主机 /run 已核验为 tmpfs。当前目录二进制 SHA-256 为 `011c84ac7a82226ca8026b9bf47dae2127a2a6fb9e21f74d18ff3d5b927b55bb`，单元为 `57bea2b34b007d9b13f004c1ca51e5b4d1c6668abf4e49a69f12c6dac15a3f81`。

若需回退，先核对没有活动租约，使用 /opt/meow-collab 下的 before-29.directory 与 before-29.service 还原独立目录二进制和单元，daemon-reload 后只重启 meow-collab-directory。复核匿名拒绝、正式账户配对和 P1 影子状态。保留 trust.json，不覆盖控制器账户数据。
