# M5 计费网络恢复、后台保护与覆盖升级

2026-12-31 · P3 对照版本 `8e4a1f27` · [实施计划](../specs/edge-device-expansion-plan.md) · [M4 长稳任务与 M5 凭据生命周期](resident-seven-day-android-lifecycle.md)

后续 [M5 休眠、进程回收及证书轮换](android-doze-rotation.md) 已扩展测试包升级预检。本文保留本次对照条件。

## 计费网络恢复后的首个请求

在独立 Android 15 ARM64 模拟器中，门户、一次性账号、双向控制、网关和 HTTPS 源站均为隔离实例。转发只通往模拟器宿主的固定测试源站。测试从发出点击开始计时，以校验完首个 64 KiB 数据块为准。上限 25 秒，计时包含前台服务启动、心跳、QUIC、开流、TLS 和首块读取。测试不会在计时前等界面，也不会在重试时再次点击启动。

- **自然切换**。旧版在连续六次计费切换后均停流，恢复非计费 Wi-Fi 后均未自动重启。六次手动恢复用时分别为 0.653、0.379、0.420、0.672、0.435、15.662 秒。最后一次先有两次未认证，随后有 58 次网关已认证但开流失败。本组未再次超过 25 秒。
- **可重复的故障路径**。恢复非计费后让心跳桥接器接收前两次请求但不及时响应。旧版单次请求 5 秒超时，失败后固定等 10 秒，两轮后约第 30 秒才有第三次机会。25 秒时前台服务仍在，成功心跳为零，1 次未认证、95 次开流失败。第三次心跳后于 30.52 秒收到数据。原始超时日志只记录了通用等待失败，无法追溯当时实际丢失了几次心跳，也不能据此认定所有慢例都由这一原因引起。
- **改动**。仅 Android 在首次有效心跳之前，对连接错误或超时最多两次缩短等待，分别为 1、2 秒。401、403、其他 HTTP 拒绝与已建立会话的轮询不加速。会话初始保持暂停，只有当前设备的有效控制响应可以解除远程暂停。网关认证只说明握手完成。旧版先报运行再启动 Rust，新版按本机传输与暂停状态显示连接、等待授权、运行或暂停，业务可用性仍靠真实下载验证。
- **后台行为**。前台服务每 500 毫秒检查网络、通知、电源及会话条件。首启等待超过 25 秒或运行后持续断开 25 秒就结束并要求重新确认。已连接会话的正常远程暂停不触发断线时限。系统通知网络被阻止时立即请求停止。保持单次 15 分钟上限，用户停止、系统回收或升级后不自动恢复转发。

## 安装和异常恢复

联调包版本码从 3 升至 4，仅绑定包从 1 升至 2。两个包分别使用独立数据和密钥。仅绑定包不声明转发服务。

- 构建时用 `M5_UPGRADE_FROM` 指向先前可信的测试 APK。离线检查双方签名有效、单一签名证书相同、包名相同、版本码增加、控制器地址和固定证书不变。任一检查失败即停止替换输出。独立复验可运行 `python3 android/standby/verify_upgrade.py 旧包.apk 新包.apk`。该测试流程不支持轮换签名或信任根。
- 初次绑定回包丢失后保留加密的待确认记录。原先恢复遇到 401 会清除凭据，新版遇到 401 或 403 保留凭据并提示核对门户。重启后仍可显式恢复。若确认未绑定或已在门户撤销，可选择“放弃恢复绑定”并二次确认仅清除本地。清除本地不会撤销服务端授权。
- 运行中升级应结束旧流，保留设备身份，不继承网络同意。升级失败时保留旧包并核实签名、版本和控制器。不要用卸载、清空数据或允许降级来代替覆盖升级。

## 隔离复验步骤

沿用[准备步骤](resident-android-live.md#复验方法)。准备专用的 MewEdgeLab16、独立 ADB 端口、临时 TLS 证书、测试签名和本机网关、账号控制器。使用当前测试网关重新编译的二进制以区分未认证和已认证后拒绝。先从对照提交编译 ARM64 宿主及两个旧包，放在下方的 base 路径。再从当前源码重建宿主。旧包和新包共用本轮测试签名及 TLS 证书。把 SDK build-tools/36.0.0 放入 PATH。以下步骤仅适用于全新、可销毁的指定模拟器，脚本开头会清空测试包数据，升级过程不清空。各场景串行使用同一组回环端口。

```sh
set -eu
test "$("$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" shell getprop ro.boot.qemu.avd_name)" = MewEdgeLab16
out=deploy/controller/local/m5-foreground-8e4a1f27
export M5_DEBUG_KEY="${M5_DEBUG_KEY:?use same temporary signing key as baseline}"
unset M5_BIND_CA M5_BIND_ORIGIN M5_LAB_CA M5_UPGRADE_FROM
sh android/standby/native/build.sh
M5_UPGRADE_FROM="$out/base-lab.apk" M5_VAULT_TEST=1 M5_LAB_CA="$certs/cert.pem" sh android/standby/build.sh "$out"
M5_UPGRADE_FROM="$out/base-bind.apk" M5_BIND_ORIGIN=https://10.0.2.2:18445 M5_BIND_CA="$certs/cert.pem" sh android/standby/build.sh "$out"
env -u M5_DEBUG_KEY M5_BIND_ORIGIN=https://10.0.2.2:18445 M5_BIND_CA="$certs/cert.pem" sh android/standby/build.sh "$out/other"
install_baseline() {
  "$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" install --no-incremental -r "$out/$1"
}
run_m5() {
  python3 -Bu android/standby/tests/foreground.py --gateway "$MAC_GATEWAY" --controller "$ACCOUNT_FIXTURE" --certdir "$certs" "$@"
}
install_baseline base-lab.apk
run_m5 --metered --metered-rounds 6 --system-stop
run_m5 --metered --startup-faults --system-stop --background-seconds 25 --upgrade-to "$out/MewEdge-foreground-lab.apk"
install_baseline base-bind.apk
run_m5 --binding-only --drop-replies --reject-recovery-once --upgrade-to "$out/MewEdge-binding-test.apk" --reject-update "$out/other/MewEdge-binding-test.apk"
install_baseline MewEdge-vault-test.apk
"$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" shell am instrument -w org.mewedge.standby.vaulttest/org.mewedge.standby.VaultTest
```

检查脚本退出码、每一项断言以及仪器输出 PASS 和 INSTRUMENTATION_CODE 为 -1。销毁专用模拟器和本轮临时证书私钥。不要将设备凭据、邀请码或测试签名密钥存入仓库。

## 验证记录

| 项目 | 隔离观察 |
|---|---|
| 离线升级预检 | 两种同签名旧包通过。跨包、异签名、相同版本、降级和换控制器被拒绝。换控制器构建失败后旧产物 SHA-256 不变 |
| 运行中更新 | 联调版覆盖安装 3 → 4。网关在 13.28 秒观察到旧流结束，未继承前台服务和启动同意。设备标识不变，未再次兑换绑定码 |
| 后台运行 | 手动确认后 HOME 并息屏 26.7 秒，5 次 HTTPS 文件校验，期间 2 次心跳 |
| 断开 Wi-Fi | 服务 0.82 秒停止，网关 8.22 秒观察到旧流关闭。模拟蜂窝成为默认网络，应用 UID 的蜂窝收发字节增量为 0。Wi-Fi 恢复后需重新勾选同意 |
| 计费 Wi-Fi 恢复 | 新版在计费切换时旧流 13.12 秒关闭。恢复并手动确认后，同样让前两次心跳超时，首个成功心跳 13.457 秒，校验首块 13.748 秒，随后点击停止，旧流 0.10 秒关闭 |
| 控制器持续不可用 | 心跳持续收到 503。25 秒内无成功心跳和业务数据，网关已认证后拒绝 94 次请求。到达时限后在轮询和释放窗口内结束，界面提示授权等待超时，控制恢复后未自启 |
| 后台拔电、撤回通知权限 | 手动启动并建立流后转入后台。两次故障分别在 0.31、13.25 秒观察到旧流关闭。恢复系统条件并再次打开应用未自启 |
| 系统停止、离线注销 | stop-app 后旧流在 13.54 秒关闭。离线注销重启后仍禁止转发，恢复网络后经用户确认完成注销，旧凭据被拒绝且设备标识更新 |
| 待确认绑定升级 | 仅绑定包收到异签名包时系统拒绝且版本不变，同签名覆盖安装 1 → 2。控制器已提交但回包丢失，首次恢复注入 401，再次结束进程并重开后恢复同一绑定，未再次兑换邀请码。首次注销回包丢失后重试成功，旧凭据被拒绝 |
| Android 15 旧文件迁移 | 扩展仪器测试先暴露了测试写入方法缺失，改为写字节后复现应用 Vault.load 调用 Files.readString 导致的 NoSuchMethodError。改用字节读取与严格 UTF-8 解码。无效编码会保留原文件。种子迁移、完整绑定与联调准入迁移、待确认状态、加密、篡改和丢失密钥检查通过 |

以上关闭用时为网关读到 EOF 或重置的时间，包含 QUIC 等待失效的时间。测试允许清空在途数据，要求自触发满 5 秒后不能再读到有效载荷、16 秒内必须确认关闭。网关和控制器均由本地测试进程提供，未开放正式流量。

定向 Rust 回归通过 510 项，失败 0 项，默认忽略 3 项。隔离网关和账号夹具另行显式运行。Clippy、Rust 格式、Ruff、Java 状态机和三种测试 APK 构建通过。完整升级链路使用加密存储的 0.3 版作为起点。随后单独修复更早版本明文文件的导入兼容性，重建两个联网包并复跑仪器测试和升级预检。更早的安装包未做整包覆盖测试。

## M4 与 P1 只读快照

- 2026-12-31 06:06:14 UTC，M4 任务仅启动 1 次，边缘端与网关仍在独立内网，无宿主端口。连续阶段已运行 2,512.18 秒，278 个样本序号连续，时间和字节数递增。最大间隔 10.27 秒，RSS 范围 5,152–7,208 KiB，当前 7,208 KiB，描述符 13。未重启、未替换测试副本。预计 2027-01-07 05:24 UTC 左右进入收尾，仍需核实最终退出码和清理结果。
- 2026-12-31 06:00:40 UTC，P1 影子服务和三个定时器 active，OBSERVING，3,091 个样本，最大间隔 30 秒，无待复核项，无调度路径导出。一台离线，另两台位于新加坡，其中一台只作见证。未修改灰度配置，未启用调度、主备接管或积分结算。

## 实机缺口

- M4 仍需物理 OpenWrt 与 Linux 小主机，覆盖断电恢复、闪存持久化、低内存、家庭网络与完整七日观察。
- M5 仍需三台授权手机，覆盖真实 SIM、双 AP 漫游、计费切换连续抓取、硬件密钥、真实拔电过热、厂商后台回收、Doze、独立通知渠道关闭、系统阻止网络和 15 分钟时限。模拟器的通知权限撤回不能代替厂商后台策略验证。
- 未验证正式签名分发、签名或证书轮换、真实商店升级、跨地区实机转发及生产账号。正式放行仍需协议和合规评审。
