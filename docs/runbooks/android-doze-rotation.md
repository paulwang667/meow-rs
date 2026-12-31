# M5 后台停止保护、安装升级与证书轮换

2026-12-31 · P3 对照提交 `f3c18560` · [实施计划](../specs/edge-device-expansion-plan.md) · [上一轮恢复与升级记录](android-reconnect-upgrade.md)

本页版本轮换命令以 `85edd9fa` 为新包源码。后续[红米准入验证](android-real-admission.md)已把仅绑定包版本码升到 4，复现本页 2 → 3 → 拒绝旧签名 4 时需使用原对照版本。

## 设备行为

应用保留单次 15 分钟、用户显式启动、充电、已验证的非计费 Wi-Fi 和通知可见等约束。普通切到后台或息屏时，在条件满足的情况下继续运行。启动和运行期间都检查轻度、深度休眠、省电及后台限制，监听系统状态广播，同时保留每 500 毫秒检查。进入休眠时终止本次会话，恢复供电或唤醒不恢复授权。参考 [Android PowerManager](https://developer.android.com/reference/android/os/PowerManager#isDeviceLightIdleMode())。

前台服务启动 Rust 宿主前同步写入应用私有的未结束标记，正常结束在释放网络绑定后清除。该标记不包含设备令牌、网络信息或启动许可。应用进程被终止且没有收到回调时，下次打开应用提示用户重新确认。启动时检查系统低内存标志，运行期间每 5 秒复查。标志为真或收到 RUNNING_CRITICAL、BACKGROUND 及以上级别的内存回调就请求停止，普通 HOME 不触发。部分历史回调在目标系统上已停用，不能假定系统回收前一定通知，参见 [Android 内存回调](https://developer.android.com/reference/android/content/ComponentCallbacks2) 和 [系统低内存标志](https://developer.android.com/reference/android/app/ActivityManager.MemoryInfo#lowMemory)。应用不请求电池优化豁免，不安排保活或自动启动。

## 两种独立的轮换流程

| 变更 | 操作 | 失败时的处理 |
|---|---|---|
| 控制器 TLS 信任证书 | 先发布同时信任 A、B 的同签名过渡包。设备在 A 上完成心跳与业务校验后，控制器切 B。确认 B 上的心跳和绑定管理链路正常，再发布只信任 B 的高版本 | 过渡期可把控制器切回仍有效的 A。若 A 已泄漏则不能再信任 A。移除 A 后停止切回 A，使用仍可信的签名发布修复包 |
| APK 签名证书 | 保持 TLS 资产和控制器地址不变，用 [apksigner](https://developer.android.com/tools/apksigner#usage-rotate) 生成一次旧签名到新签名的授权链。候选包签名必须可验证，内嵌链首尾必须对应旧包和新包。仅为旧签名保留继承安装数据所需能力 | 缺失证明、证明不匹配或多余能力时停止。轮换后继续使用新签名发布更高版本，不用旧签名覆盖或卸载来回退 |

构建命令需要显式传入可信旧包。默认预检要求包名、签名、控制器地址和证书一致，版本码递增。TLS 过渡只允许 A → A+B → B，禁止换序、重复及直接替换。Android 设备 API 和心跳共用同一组随包提供的证书，配置缺失或解析失败时不使用系统信任根。签名轮换和 TLS 轮换必须分开发包。当前预检只支持两代单签名测试包及单步签名链。实验采用两个不同密钥的自签名 TLS 证书，不代表对共用 CA 的任意服务器叶证书做了公钥固定。

## 隔离复验

使用[上轮环境说明](android-reconnect-upgrade.md#隔离复验步骤)中的专属 Android 15 ARM64 模拟器、隔离账号、门户、本机网关和测试 HTTPS 源站。准备两个独立的临时 HTTPS 证书目录，分别为 certs 和 next，证书覆盖 10.0.2.2。新旧签名都仅供测试。轮换使用新生成的演练签名，旧包复用前序演练签名。证书、密钥及签名链路径用绝对路径。只用本地测试签名，禁止使用正式发布密钥。

使用对照提交预先构建两个旧包，放入 out/base。构建下方新包前切换到当前源码，重建 ARM64 宿主。SDK Build Tools 36.0.0 必须在 PATH。默认调试密钥口令仅适用于这些临时演练文件。

```sh
set -eu
out=deploy/controller/local/m5-foreground-f3c18560
lab=MewEdge-foreground-lab.apk
bind=MewEdge-binding-test.apk
export M5_DEBUG_KEY="$old_test_key"
unset M5_BIND_CA M5_LAB_CA M5_NEXT_CA M5_UPGRADE_FROM M5_SIGNING_LINEAGE M5_VERSION_CODE M5_TLS_STEP
sh android/standby/native/build.sh
M5_LAB_CA="$certs/cert.pem" M5_UPGRADE_FROM="$out/base/$lab" M5_NEXT_CA="$next/cert.pem" M5_TLS_STEP=stage M5_VAULT_TEST=1 sh android/standby/build.sh "$out/dual"
M5_LAB_CA="$next/cert.pem" M5_UPGRADE_FROM="$out/dual/$lab" M5_VERSION_CODE=6 M5_TLS_STEP=retire M5_VAULT_TEST=1 sh android/standby/build.sh "$out/retired"
apksigner rotate --out "$next/lineage" --old-signer --ks "$old_test_key" --ks-pass pass:android \
  --set-installed-data true --set-rollback false --set-shared-uid false --set-permission false --set-auth false \
  --new-signer --ks "$next/test.p12" --ks-pass pass:android
(
  export M5_BIND_ORIGIN=https://10.0.2.2:18445 M5_BIND_CA="$certs/cert.pem"
  M5_VERSION_CODE=4 M5_UPGRADE_FROM="$out/base/$bind" sh android/standby/build.sh "$out/old-signer"
  export M5_DEBUG_KEY="$next/test.p12"
  sh android/standby/build.sh "$out/unlinked"
  M5_UPGRADE_FROM="$out/base/$bind" M5_SIGNING_LINEAGE="$next/lineage" sh android/standby/build.sh "$out/rotated"
)
python3 -B -m unittest android.standby.tests.test_upgrade
```

分别在空白测试安装上执行下面三个场景。使用同名 AVD 时，先结束上一个场景并销毁其测试数据，再装对应起点包，不能在一次覆盖升级过程中卸载或清掉数据。仅指定全新 MewEdgeLab16，不复用其他会话的 ADB。脚本在开始时会清除测试应用数据，并在两种 Doze 测试结束时恢复原来的空闲模式开关。控制器测试夹具限时 420 秒，不将长时间压测等同于该回归测试。

```sh
test "$("$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" shell getprop ro.boot.qemu.avd_name)" = MewEdgeLab16
test_m5() {
  "$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" install --no-incremental -r "$1"
  shift
  python3 -Bu android/standby/tests/foreground.py --gateway "$MAC_GATEWAY" --controller "$ACCOUNT_FIXTURE" --certdir "$certs" "$@"
}
test_m5 "$out/base/$bind" --binding-only --drop-replies --reject-recovery-once \
  --reject-update "$out/unlinked/$bind" --upgrade-to "$out/rotated/$bind" --reject-old-signer "$out/old-signer/$bind"
test_m5 "$out/base/$lab" --cached-kill --upgrade-to "$out/dual/$lab" --retire-to "$out/retired/$lab" --next-certdir "$next"
# 另一个空白模拟器，或在专用测试实例重置后单独执行
certs="$next"
test_m5 "$out/retired/$lab" --lifecycle --background-seconds 120
```

## 实测记录

| 场景 | Android 15 模拟器观察 |
|---|---|
| 普通息屏 | 92.7 秒，18 次 HTTPS 内容校验、9 次成功心跳 |
| 轻度 Doze | 保持接电，读回 IDLE，前台服务及旧流在 0.55 秒内结束。退出休眠后手动确认，1.534 秒取得首块数据 |
| 深度 Doze | 保持接电，读回 IDLE，前台服务及旧流在 0.46 秒内结束。退出休眠后手动确认，0.849 秒取得首块数据 |
| 转发时强制停止 | am force-stop 后网关在 9.00 秒观察到旧流关闭。重新打开提示上次中断，标识不变，未自动启动。手动确认后 0.673 秒完成首块校验 |
| 后台缓存进程 | 无活动会话时使用 am kill，确认旧 PID 消失，重新启动新 PID，绑定不变且无前台服务 |
| APK 签名 | 仅绑定包 2 → 3。拒绝不带授权链的新签名，接受带授权链的更新，再拒绝旧签名的更高版本 4。绑定回包丢失后升级，恢复首次遇到 401，重启恢复同一身份，没有二次兑换。注销重试成功，旧令牌失效 |
| 控制器 TLS | 联调包运行中连续覆盖 4 → 5 → 6，两条旧流分别于 9.16 和 13.38 秒关闭。过渡版在 A、B 上均能转发。换到仅 B 的版本后，退回 A 的 25 秒内成功心跳 0 次，95 次已认证开流请求被拒绝。切回 B 后重新确认，2.112 秒校验首块。设备注销请求在 A 上未送达，B 上重试成功 |

关闭时间为网关读到 EOF 或重置的时间，包含 QUIC 超时。每次测试都读尽已有在途数据，要求触发满 5 秒后无新载荷、16 秒内连接结束。每次手动恢复均从点击到校验首个 64 KiB HTTPS 文件块计时。连续升级与轮换均使用测试服务，不经过 P1。

两分钟复测还验证了正常息屏 123.5 秒、24 次下载与 12 次心跳。轻度和深度 Doze 的网关旧流关闭时间分别为 0.29、0.26 秒。该次进程终止后的手动恢复已通过，后续内存测试注入 BACKGROUND 时被系统拒绝，因此没有把这一轮计为全流程通过。前台服务仍属于前台进程，后续测试改用显式 RUNNING_CRITICAL 注入。

修正后单独重跑完整生命周期，息屏 21.6 秒完成 4 次下载和 2 次心跳。轻度、深度休眠和进程终止均重新通过。收到 RUNNING_CRITICAL 后旧流 0.18 秒关闭，提示内存紧张且未自启。手动确认后 0.621 秒完成首块校验，正常停止和注销均通过。该回调为模拟注入，系统低内存标志仅做了状态机测试。临时 AVD 已还原两种空闲开关并关机清理，新签名及临时 TLS 私钥已销毁。

移除旧证书后另外复测完整旧版密钥迁移、待确认状态、不可导出密钥、损坏与丢失密钥保护，仪器测试通过。Rust 定向回归 511 项通过、0 项失败、3 项默认忽略，另单独运行了网关和控制器夹具。Clippy、Rust 格式、Ruff、Java 状态机和 4 组 Python 升级预检测试通过。

## 隔离状态

2026-12-31 06:31:45 UTC，M4 七日长稳任务仅启动一次，边缘端与网关均在独立内网，无宿主端口。连续阶段已运行 4,041.4 秒，446 个样本序号连续，时间和字节计数递增，最大间隔 10.30 秒。RSS 范围 5,152–7,216 KiB，当前 7,208 KiB，描述符 13。未重启或替换长稳任务。按原任务计划预计 2027-01-07 05:24 UTC 左右进入收尾。

2026-12-31 06:27:09 UTC 只读检查 P1 时原候选为暂停，06:28:56 UTC 复查时重新出现一个新加坡影子候选。两次均为 OBSERVING，影子服务和三个定时器 active，未导出调度路径。第二次共 3,155 个样本，最大间隔 30 秒，无待复核项。没有干预暂停状态，未修改灰度设备、服务或配置，地区调度和积分结算保持关闭。

## 实机缺口与后续门槛

- M4 容器七日任务还需验收最终退出状态、资源趋势和清理结果。独立 Linux 小主机、OpenWrt 的物理断电、闪存持久化、最低内存档和家庭网络均待实测。
- M5 此次只操作临时 Android 15 ARM64 模拟器。强制 Doze 保持接电以隔离拔电条件，不能代替自然待机。强制停止、后台进程终止和内存信号不能代替真实低内存回收。仍需三台授权设备验证实际厂商策略、自然休眠、低内存、热保护、通知渠道、真实 SIM、双 AP 漫游、15 分钟完整时限及长期在线率。
- 未在应用商店、正式签名服务、真实证书链或生产账号下运行，未验证多代签名、证书到期或私钥泄漏处置。测试通过不开放地区调度或积分结算。
