# C0 局域网设备协同 · Mac 与 Android

2026-12-31 · P3 基线 `d0f4bcdf` · [协议与命令行](iroh-collaboration.md) · [实施计划](../specs/edge-device-expansion-plan.md)

> 当前版本新增[同账户设备目录、互信、续传和批量任务](iroh-account-collaboration.md)。下文保留手动交换设备码的基础流程。

## 使用方式

1. 两台本人设备使用可直连的 Wi-Fi。桌面版进入「查看明细 → 局域网设备协同」，填本机私网 IPv4，点「打开协同面板」。也可以单独运行 `target/debug/meow-collab --bind "$MAC_WIFI:0" panel`，在本机浏览器打开打印的网址。该网址的片段是临时管理凭据，只在本机使用，不发给对方。
2. 在已授权 Android 测试机启动「MewEdge 局域网协同」。本机地址来自当前 Wi-Fi。应用只需要联网与网络状态权限。本轮独立包与转发、待机包分开安装。
3. 双方通过可信渠道交换页面里的「本机设备码」，包含公钥与私网地址。分别添加设备备注、核对完整设备码，在列表中选择对方，按需勾选允许收文件或允许本机处理缩略图，点「使用此设备」。备注不代表身份。每次仅信任一个对端，选中后实际发送才建立 iroh 连接。
4. 双端可选择并发送文件，最大 32 MiB。收件区展示长度与摘要，接收方自行保存为 `.bin`。可信来源也应核实文件内容。发送方原始文件名和本机路径不传给对方。
5. Android 选择 JPEG 或 PNG 后点「生成缩略图」，需在电脑开启处理权限。电脑和手机均能查看状态、取消尚未完成的任务、预览并保存 JPEG。单图上限 4 MiB、1600 万像素。图片可能包含个人元数据。仅运行内置处理器，不接受远程代码。Android 本轮作为任务提交端，执行在电脑。
6. 确认收到并保存所需文件后，双方各自「断开并清除」。若任务在对方运行，请先取消并等到双方确认，再断开。断开本机不能保证对方已有副本被删除。桌面关闭网页不会停止本机服务，返回客户端点击「停止协同」，或在独立命令行终端按 Ctrl-C。Android 退出前台即结束本轮服务，系统选择文件与保存对话框除外。

## 数据与授权边界

- 面板只通过随机端口监听本机回环，接口检查主机与临时令牌。两个设备分别持有临时身份。双方数据通过独立的 `meow/collab/1` 端点直传，不经过面板 HTTP、ADB 反向代理、平台网关或 WebRTC 中继跨设备传输。
- 设备列表和发送侧任务记录保存在本次页面。重新加载可能丢失发送记录。未接入平台同账户认证或自动发现。断开后会话失效，接收端停止本机队列并回收临时收件。异常杀进程时不保证临时目录立即被回收。
- Android 使用应用级 JNI 全局引用，在创建 iroh 端点前完成 NDK 上下文初始化。监测默认 Wi-Fi 网络丢失或切换。未验证厂商后台限制、网络切换或跨网重连。
- 不使用 P1 账户、M4 长稳实例、生产密钥、调度或积分账本。调试版仅在独立测试设备使用，不作发行包。

## 构建与隔离复验

从 P3 工作树根目录运行。Android 使用 JDK 21、SDK 36、Build Tools 36.0.0、NDK 27.3.13750724 与 Rust aarch64-linux-android 目标。输出目录和临时签名材料只放在本机私有临时目录。

```sh
cargo build --locked -p meow-collab -p meow-edge-gui
cargo test --locked -p meow-collab
cargo test --locked -p meow-edge-gui --test shell
sh android/collab/native/build.sh
trial=$(mktemp -d)
sh android/collab/build.sh "$trial"
```

默认包不开启 WebView 调试。页面回归脚本需要 Node 22.4+、Playwright 与独立 Chrome。按本机路径设置 `CHROME_BIN` 和 `COLLAB_BIN`。默认双回环模式不访问手机。

```sh
node scripts/check-iroh-panel.cjs
```

真机验收仅在已确认机型、获得授权、同名包不存在的测试机上使用。`SERIAL` 为已连接的指定测试机，`MAC_WIFI` 是 Mac 的私网地址。测试期间不要切换网络或离开页面。每次只读取该试验包自己的调试端口。结束后核对安装包 SHA-256 与本轮产物相同再卸载。

```sh
COLLAB_INSPECT=1 sh android/collab/build.sh "$trial"
adb -s "$SERIAL" install --no-incremental -t "$trial/Collab.apk"
pkg=org.mewedge.collab.trial
adb -s "$SERIAL" shell am start -W -n "$pkg/.Main"
pid=$(adb -s "$SERIAL" shell pidof "$pkg" | tr -d '\r')
port=$(adb -s "$SERIAL" forward tcp:0 "localabstract:webview_devtools_remote_$pid")
COLLAB_WIFI="$MAC_WIFI" COLLAB_WEBVIEW="$port" node scripts/check-iroh-panel.cjs
adb -s "$SERIAL" forward --remove "tcp:$port"
```

## 红米 22101317C 实测记录

Android 13 ARM64，WebView 393 CSS 像素宽。Mac 使用当前机器运行的独立协同进程和隔离 Chrome。真机连接与执行使用与桌面入口相同的 Rust 面板及处理器。未启用现网桌面客户端。首版因 NDK 上下文尚未初始化而在启动时崩溃，修复后原签名覆盖安装并完成下列验证。

| 项目 | 观测 |
|---|---|
| 设备选择 | 双端分别输入对方设备码并授权，使用不同密钥和真实 Wi-Fi 地址 |
| 红米 → Mac | 61,440 字节，读取接收内容并与输入逐字节核对通过 |
| Mac → 红米 | 122,880 字节，红米临时收件区读取内容一致 |
| 任务提交与回传 | 红米提交 960×540 PNG，Mac 执行，双端均解码并显示 320×180 JPEG |
| 取消 | 红米提交 4000×4000 PNG，查询到 running 后操作取消。双端均为 cancelled，均无预览，再次取回被拒绝 |
| 清理 | 双端断开，列表清空。移除该包调试端口，核对 APK 摘要后卸载并断开本轮无线 ADB 连接 |

测试通过 WebView 调试接口注入合成文件并操作本轮应用控件，未读取个人文件。未走 Android 系统文件选择器、外部存储保存和桌面已安装版本的人工点击流程。桌面原生入口另用 Harness 测试。以上不证明公网穿透、长稳或生产准入。

桌面入口在 680×480 和 860×700 的滚动明细页检查地址输入、按钮布局及非法地址拒绝。键盘测试覆盖输入地址、经过协同按钮和返回主页。桌面 shell 测试 52 项通过，原有需专用地区环境的 1 项按默认设置跳过。用相同 PNG 单独启动 GUI 与命令行的 worker，输出 JPEG 完全一致。协同模块 5 项测试及双回环页面复验通过。
