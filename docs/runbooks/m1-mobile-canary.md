# M1 移动管理门户灰度验收记录

> 追加验证见[非住宅出口真实 HTTPS 停流记录](m1-live-pause-canary.md)。下文保留首次验收时的网络分类和验证边界。

2026-12-30，UTC。关联[实施与验收计划](../specs/edge-device-expansion-plan.md)和[灰度环境说明](ai4opc-canary-deployment.md)。本轮验证一台已入网 Mac 与 [移动门户](https://cp.ai4opc.com.cn/portal) 之间的管理链路。消费放行和住宅资格另行验收。

## 部署清单

| 对象 | 版本和结果 |
|---|---|
| 控制器 | `de73882c`，SHA-256 `7f67e46bd2a04d272e5c660e406c4cc27919917effcdc5144dcfb3d053dd8d3c`。公网 HTML 与源码一致，匿名读取控制及提交合法心跳体均为 401 |
| 灰度网关 | `de73882c`，SHA-256 `b7a82847ecbb1f0ac7d9c3484558359ae87ec59aef794e55eb96e99ee2d8c75a`。确认无活动流后升级，保留原路由，原节点重连。按入网手册为测试 Mac 添加动态准入 |
| macOS arm64 | `d7a86d3f`，MewEdge 0.30.0 内测版。修复启动时空参数覆盖既有入网同意记录。应用包与后台二进制逐一比对，保留原设备密钥与配置，已备份旧应用 |
| 灰度下载 | `7a64c15c`，[DMG](https://www.ai4opc.com.cn/canary/MewEdge-0.30.0-macos-arm64-canary-d7a86d3f.dmg) 与 [SHA-256](https://www.ai4opc.com.cn/canary/MewEdge-0.30.0-macos-arm64-canary-d7a86d3f.dmg.sha256)。签名为 ad-hoc，未做 Apple 公证。磁盘映像校验和公网回下载比对通过，SHA-256 `3bbfb499673ba1f82160941bd8fd8f093d757b0e8ad68a56cc2e502254dc33b3` |

控制器切换前停写，将 WAL 和 5 个实际存在的 JSON 文件加密备份，恢复到独立目录，逐文件比对一致。修复 GNU stat 在失败时将文件系统描述混入权限值的问题，macOS 合成演练与服务器实测均通过。服务端保留上一版控制器、网关、下载页、独立保管口令及加密状态备份。旧版客户端下载链接保留。回退时遵循计划第 2.D 节，保持兼容心跳接口，不用旧账本覆盖新账本。

## 测试边界与结果

- Android 13 真机，系统浏览器，使用已入网 Mac 的设备凭证通过灰度配对接口签发一次性码，由测试程序在手机页面输入。登录成功，重复兑换被拒绝（401）。没有把长期设备凭证传给手机。二维码响应为 29 行，未实拍扫码。
- iPhone 17 Pro 模拟器，临时 WKWebView 使用独立会话访问同一公网地址。配对、余额、用量和设备控制加载通过，页面内容宽与视口均为 402 CSS px，无部分加载告警。未测 iPhone 真机 Safari。
- 设备与账户信息仅在本机留存截图，仓库不记录真实短 ID、配对码、令牌、完整 IP 或账户截图。以下为单次观察，不能据此推断 P95。

| 用例 | 结论 | 证据及未覆盖项 |
|---|---|---|
| A1 已有流停流 | PASS（受控回环） | `confirmed_pause_stops_existing_stream` 复跑通过，已打开的回显流不可继续，暂停期拒绝新流，恢复后新流可用。灰度 Mac 无合格出口，未进行公网带流量实测 |
| A2 手机暂停 | PASS（控制面） | 06:01:26.806 点击，06:01:33.245 本地状态文件显示汇总暂停与远程暂停均为真，约 6.4 秒。手机先显示等待确认，后显示远程已暂停。仅能确认在 06:01:58 截图时已显示，不据此判定 30 秒目标。网关两台在线，活动流均为 0 |
| A3 交叉控制 | PASS（远程先暂停） | 叠加本机暂停后，06:02:40.343 手机确认恢复，06:02:51.104 远程标志清除，约 10.8 秒。汇总仍暂停，手机提示需在本机继续。本机继续后两标志均清除，网关已连接 |
| A4 服务断开与恢复 | PASS（Mac 服务） | 远程暂停期间重启客户端，确认仍暂停。恢复后 06:04:38 停后台服务，06:05:29 手机显示离线和上次心跳，服务重新启动后约 21 秒重新显示设备及资格。未做弱网和控制器带暂停重启 |
| A5 撤销 | PASS（取消），BLOCKED（真实撤销） | 真机打开撤销确认，取消后设备凭证与授权继续有效。保留原有设备及同账号其他设备。实际撤销、旧邀请、跨账号隔离只在测试数据验证，真撤销需一次性测试设备 |
| A6 手机体验 | PASS（手动配对和退出） | Android 实机配对、余额、设备列表、暂停、恢复、取消撤销、退出回到空白配对框通过。iOS 模拟器独立会话已退出，应用已清理。没有验证实拍扫码、拒绝相机、Android Chrome 真机、iPhone Safari 真机或全部深浅色组合 |
| A7 账本 | PASS（无新增），BLOCKED（历史对账） | 手机可用积分、今日贡献、冻结积分与本人钱包汇总一致。完成测试后将预升级加密备份再次恢复到隔离目录，WAL 与线上逐字节一致。未新增消费，未做真实扣费验收 |

## 反向代理复核

`c18eb0a8` 在灰度站点配置顶层引用 [HTTP 配置](../../deploy/controller/nginx/portal-http.conf)，仅在控制器 HTTPS 反代的 `location /` 引用 [请求配置](../../deploy/controller/nginx/portal-location.conf)。两文件放在服务器 `/etc/nginx/mew-m1/`。修改前备份站点文件，`nginx -t` 通过后平滑重载。回退使用备份站点文件，先测试语法再 reload，避免影响同主机其他域名。

- 仅 `/portal`、`/portal/` 允许同源请求相机，保留浏览器授权。控制台及 API 仍禁止相机。麦克风和定位保持禁用。
- 门户、账号与本人钱包响应设置 `private, no-store`。账号和本人钱包按来源 IP 合计 30 请求/秒，突发允许 120，超限返回 429。此值为单机试点初值，未做高并发压测。共享出口扩大前按误限流情况修订。
- 代理更新后通过桌面 Chrome 390 px 移动视口独立配对，19 个不同 API 路径返回防缓存头，无请求错误。校验安全刷新 Cookie、刷新后重新加载、退出均通过。该浏览器未展示扫码入口，手动配对可用。

## 遗留风险和下批门槛

1. **保留资格限制。** 本机网络分类为 `unclassified_network`，恢复后门户显示资格异常。两台网关连接不代表两个可计费住宅出口。动态准入在网关重启后需重新核查。没有更改消费路由或手工覆盖网络分类。
2. **对账差异仍需跟进。** 升级前和只切换控制器后均为 expected 1、extra 3、missing 0、bytes_mismatch 0。3 条为 12 月 29 日的历史 Capture，早于旧网关进程本次启动，缺少对应现场审计，不能判定为误记。网关重启后 expected 0、extra 4，其余仍为 0。第 4 条与事先保留的网关审计 trace 及双向字节和一致。审计来自网关内存，重启后不含旧事件。未做调账。应在放量前落盘保存审计并按同一时间窗口复核。
3. **补齐真实数据面。** 先取得可分类的授权测试出口和可撤销设备，再用受控长连接验证手机暂停后无法继续传输、新连接被拒、恢复仅新流可用。补做双向交叉控制、弱网、真实撤销、真机 Safari 与回退演练。当前结论仅支持继续 M1 小范围联调，不放行 G1、消费流量或算力试点。

复验命令均在仓库根目录执行。

```sh
node --test crates/meow-controller/tests/portal_ui_test.cjs
cargo test --locked --offline -p meow-app --test enrolled_edge_startup
cargo test --locked --offline -p meow-iroh --test e2e_admission confirmed_pause_stops_existing_stream
cargo test --locked --offline -p meow-billing --test account_api
cargo clippy --locked --offline -p meow-app --bin meow --test enrolled_edge_startup
bash scripts/release/drill-backup-restore.sh
```
