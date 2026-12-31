# M4 七日长稳与 M5 设备凭据生命周期

2026-12-31 · P3 基线 `664414fa` · [实施计划](../specs/edge-device-expansion-plan.md) · [前置环境与构建步骤](resident-recovery-android-binding.md)

后续进展见 [M5 恢复超时对照与升级验证](android-reconnect-upgrade.md)，下文保留本轮原始观察。

## M4 运行记录

当前状态为观察中。Mac 上的单次用户会话任务于 2026-12-31 05:23:24 UTC 启动。两次异常中止演练后，约 05:24:25 UTC 开始 604800 秒连续采样。预计 2027-01-07 05:24 UTC 左右进入收尾。没有设置自动重启，不把多个运行窗口拼接成七日。

本次使用上一轮校验通过的 ARM64 归档，SHA-256 为 `8dfdd2adf804b2d20049e3e6460eabd60faefabd10c75b4364383aa5c61864a5`。重新校验安装器、两份归档、Linux 测试网关和固定脚本副本。临时目录和容器与后续源码修改分离。Docker Compose 的边缘设备与网关使用内部网络，不映射宿主端口。控制器及 HTTPS 源站为测试夹具，没有连接 P1、正式调度器和积分结算系统。

- 任务由当前用户 launchd 运行，标签为 `local.meow.m4.soak.664414fa`。任务期间用 caffeinate 阻止空闲休眠。退出登录、重启、手动休眠、Docker Desktop 中断或清理临时文件都可能导致本次窗口失效。
- 首轮已验证网络保护、远程暂停、下载中强制中止后恢复 8,551,442 字节预留用量，以及第二次中止后保留本地暂停。之后每轮下载 64 KiB HTTPS 文件，校验内容、心跳、连接与流回收，记录进程常驻内存和文件描述符。
- 从本机 P3 工作树读取运行目录。日志可能包含本机路径，不上传整份环境。

```sh
run=$(cat deploy/controller/local/m4-seven-664414fa/run-directory)
launchctl print "gui/$(id -u)/local.meow.m4.soak.664414fa"
cat "$run/started.utc"
tail -5 "$run/soak.log"
tail -5 "$run/events.log"
if test -f "$run/exit-code"
then
  cat "$run/exit-code" "$run/ended.utc"
fi
```

最终验收同时要求退出码 0、日志包含 `PASS soak 604800 seconds` 和 `PASS local opt-out`、无中断和未解释的资源增长、临时容器及卷清理完成。未生成退出码时还需核对任务进程与最近样本，单凭日志存在不能判定仍在运行。详细阈值见[复验说明](resident-recovery-android-binding.md#复验)。结束后应留存汇总，删除临时输入快照。专用网段被占用期间不要并行运行另一份同地址的 M4 验证。

## M5 设备密钥与恢复

### 本地存储

联网版和仅绑定版分别使用应用私有目录与独立的 Android Keystore AES-256 包装密钥。设备 Ed25519 种子、设备令牌、绑定状态和仅联调版持有的网关准入值保存在同一个 AES-GCM 文件中。每次写入使用系统生成的 IV 和包名相关的附加认证数据。AtomicFile 写入、同步及读回核对成功后才提交绑定。备份仍关闭。

- 首次启动迁移旧版 `edge.key`、`edge.json` 和 `admission`。检查旧设备标识，密文可解后清理旧文件。旧版仅有种子时保留同一身份。删除文件不能保证物理闪存历史块不可恢复。
- 文件损坏、密钥丢失、控制器地址变化或身份不匹配时禁止运行。不得静默换密钥。用户可在门户撤销旧设备，再明确清除不可用的本地数据。
- 包装密钥不可直接导出。Rust 转发需要在进程内使用解封后的种子，当前未提供硬件证明、StrongBox 保证或进程内存保护承诺。参见 [Android Keystore 说明](https://developer.android.com/privacy-and-security/keystore)。

### 用户操作与协议

| 情形 | 本机和服务端行为 |
|---|---|
| 开始绑定 | 仍须由门户签发针对本机的十分钟单次码。v2 客户端生成随机 256 位设备凭据，先保存待确认状态，再对凭据、验证码、设备和协议版本签名。服务器只存凭据摘要。旧 v1 签名仍由服务端产生凭据。 |
| 请求已生效但回包丢失 | 重开应用点“恢复绑定”。通过 `POST /api/v1/account/android-device` 提交本机签名的 recover 与原凭据。控制器核对身份、归属、有效凭据和 Android 专属邀请记录，仅返回绑定元数据，不消耗第二个码、不补发令牌。未形成有效记录时需要在门户核实。 |
| 注销本机 | 确认后先持久化待注销，禁止转发。通过同一路径提交单独签名的 unregister，撤销该设备归属、凭据与设备会话，不注销账号或其他设备。收到成功响应后删除密文及包装密钥，再生成新的本机身份。 |
| 注销时网络不可用或回包丢失 | 保持待注销，重启仍禁转发。接电并恢复安全 Wi-Fi 后点“重试注销”。服务端对同一已撤销绑定返回确认。离线期间尚未取得服务端确认，可从门户撤销。 |

签名包含操作名称和设备凭据，普通心跳令牌或浏览器会话单独不能执行恢复和注销。测试 TLS 适配器仅向模拟器联调包提供独立准入头。实际服务端不签发转发准入。账户持久化与所有权写入仍跨存储，若所有权已写入但凭据未落盘，需先在门户处理异常记录，禁止凭未完成的绑定直接放行。

### 后台保护

前台服务只允许用户主动启动，单次上限 15 分钟。启动及运行中检查通知权限与通知渠道、后台限制、省电模式、设备空闲状态、网络绑定、充电和温度。失去条件就结束本次转发。系统停止应用后不设置自动拉起任务，不请求忽略电池优化。系统终止进程时可能没有应用回调，验证以网关旧流关闭和重开后的未授权状态为准。参见 [Android 用户停止应用说明](https://developer.android.com/develop/background-work/services/fgs/handle-user-stopping)。

### 隔离复验

沿用[证书与模拟器准备](resident-android-live.md#复验方法)，重新编译本轮本机控制器、网关测试程序和 Android ARM64 宿主。仅使用全新 MewEdgeLab16、专属 ADB 端口和一次性账号。测试会清空测试应用，切换网络，模拟电池状态和进程退出。不得指定真机、其他会话的 ADB 服务或灰度控制器。

```sh
set -eu
test "$("$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" shell getprop ro.boot.qemu.avd_name)" = MewEdgeLab16
out=deploy/controller/local/m5-foreground-664414fa
unset M5_BIND_ORIGIN M5_BIND_CA M5_LAB_CA
sh android/standby/native/build.sh
M5_LAB_CA="$certs/cert.pem" M5_VAULT_TEST=1 sh android/standby/build.sh "$out"
M5_BIND_ORIGIN=https://10.0.2.2:18445 M5_BIND_CA="$certs/cert.pem" sh android/standby/build.sh "$out"
install_test_apk() {
  "$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" install --no-incremental -r -g "$out/$1"
}
install_test_apk MewEdge-foreground-lab.apk
install_test_apk MewEdge-vault-test.apk
install_test_apk MewEdge-binding-test.apk
"$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" shell am instrument -w \
  org.mewedge.standby.vaulttest/org.mewedge.standby.VaultTest
python3 -Bu android/standby/tests/foreground.py --binding-only --drop-replies \
  --certdir "$certs" --gateway "$MAC_GATEWAY" --controller "$ACCOUNT_FIXTURE"
python3 -Bu android/standby/tests/foreground.py --system-stop --metered --background-seconds 45 \
  --certdir "$certs" --gateway "$MAC_GATEWAY" --controller "$ACCOUNT_FIXTURE"
```

仪器测试使用独立 APK，必须检查输出含 PASS 和 INSTRUMENTATION_CODE 为 -1。卸载或销毁本轮专用模拟器及测试私钥。重建包时使用全新的证书。仪器测试入口未加入绑定包和联调包。

### 本轮观察

- Keystore 仪器测试验证旧种子迁移、包装密钥不可导出、密文读写、篡改检测、丢失密钥时不自动生成替代密钥和待注销状态落盘。使用模拟器，未证明真机硬件安全等级或完整旧版安装包覆盖升级。
- 仅绑定版在真实隔离门户签发单次码。测试适配器在控制器处理成功后分别丢弃绑定、首次注销回包。两次强制结束应用并重启，恢复没有二次消耗绑定码。注销重试成功后旧凭据心跳返回 401，新设备身份与旧身份不同。绑定版没有转发服务和测试准入。
- v1、v2 控制器测试均在绑定后重新载入持久化数据，覆盖伪签、换设备、权限隔离、签名操作篡改、恢复、重复注销和注销后心跳拒绝。账本序号未改变。
- 2026-12-31 05:37:51 UTC 只读复核 P1，影子服务和三个定时器均 active，状态 OBSERVING，3,041 个样本，最大间隔 30 秒，无待复核项、无调度路径导出。未部署至灰度，地区调度、主备接管和积分结算保持关闭。
- 联调版经过门户绑定、进程重启和手动确认，网关经 Rust 宿主下载固定 HTTPS 文件。第一轮息屏 47.9 秒，9 次完整文件校验、6 次心跳。Wi-Fi 断开及计费切换均停流，恢复为非计费网络后再启动时有一次新下载在 25 秒内未建立，原因未确定。该轮未完成后续用例。
- 完整复测先等待服务进入运行状态，再对后两次新下载单独记录建立耗时，等待上限 45 秒。两次分别用时 0.04 秒及 0.06 秒。旧流验收保持原有标准，5 秒后不得继续读到载荷，16 秒内必须读到 EOF 或重置，读超时判失败。复测息屏 22 秒，完整校验 4 个文件和 4 次心跳。以下是这次的结果，时间含控制及采样开销。

| 独立事件 | 网关观察到旧流结束 | 恢复行为 |
|---|---|---|
| Wi-Fi 关闭 | 8.21 秒 | 0.79 秒观察到前台服务结束，模拟蜂窝成为默认网络，应用 UID 收发增量 0 字节，恢复后需重新确认 |
| 手动停止 | 0.10 秒 | 再次确认后才可发起新下载 |
| Wi-Fi 变为计费 | 8.19 秒 | 恢复初始计费设置后未自行重启 |
| 后台模拟拔电 | 0.24 秒 | 恢复电源并打开应用后仍未启动 |
| 系统 stop-app | 8.42 秒 | 应用重新打开后未恢复转发 |
| 无 Wi-Fi 时注销 | 当时已无活动流 | 确认未向模拟蜂窝发注销请求。强制重启仍禁转发，恢复 Wi-Fi 主动重试后注销成功，旧凭据返回 401，本地身份更新 |

Rust 定向测试通过 508 项，默认忽略 3 项，随后新增的 v2 跨控制器重启测试及原有账号用例也单独通过。Clippy、Rust 格式、Ruff、Java 状态机和调试 APK 签名检查通过。

## 实机缺口与放行条件

- M4 尚未取得七日最终结果。需在物理 OpenWrt 和 Linux 小主机验证真正断电、自启动、闪存持久性、最低内存档、家庭网络延迟和 DNS 基线。模拟 SIGKILL 不包含这些条件。
- M5 需要三台获授权真机，覆盖厂商电源管理、真实拔电和过热、Doze、内存回收、通知渠道关闭、完整超时、真实 SIM 与双 AP 漫游。模拟器 stop-app 仅验证用户经系统主动终止。计费恢复后的新流建立需在真机重复观察。
- 发布仍需硬件密钥能力核实、正式签名、协议全文及合规评审、完整安装升级与账户异常恢复验证。未触发家庭试点、地区调度或积分结算。
