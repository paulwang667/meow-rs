# M4 安装包部署与 M5 Android 前台转发联调

2026-12-31 · P3 基线 `0f68aedb` · [实施计划](../specs/edge-device-expansion-plan.md) · [安装与回滚、无网待机版](resident-forward-android.md)

此页保留 `667030f6` 的历史实测。当前版本使用独立的 Android 签名绑定接口，后台时限和复验步骤见[后续记录](resident-recovery-android-binding.md)。

## 验收范围

使用当前 Mac、Docker Desktop 的 ARM64 Linux 和专用 Android 15 ARM64 模拟器。没有操作其他会话的一加手机或接入 P1。cluster、vsdev 的 SSH 连接超时，test 缺少本地连接程序。没有独立物理小主机、OpenWrt 或获授权的无线 Android 真机参加。正式主备接管、地区调度和积分结算均关闭。

| 对象 | 本轮结果 | 还需验证 |
|---|---|---|
| M4 | 发布归档内的 ARM64 程序从安装目录运行。独立健康与控制心跳、HTTPS 转发、保护暂停、远程暂停、解除和本地撤销均通过 | 实际路由器或小主机、服务管理器启动、硬断电与持久配额、家庭网络基线、七天稳定性 |
| M5 | 一次性邀请码绑定、进程重启保留绑定、前台通知、Rust QUIC 转发、Wi-Fi 切换保护及手动恢复通过 | 三台授权手机、真实 SIM 与不同 Wi-Fi 之间切换、运营商计量、系统回收和长时运行、正式分发及服务类型评审 |

## M4 安装与转发

[部署脚本](../../deploy/resident/installed.py)使用两台临时容器，内部专用网段、无默认路由、无端口映射，运行账号 65532，根文件系统只读，内存上限 128 MiB。内网为固定数字地址，不能把该地址用于外部设备。专用网关容器同时提供 TLS 源站和模拟控制服务。控制端只处理健康、暂停和心跳，未部署账号及计费接口。边缘容器通过原安装脚本验证归档摘要，写入临时根目录，使用 systemd 模板对应的启动参数直接运行。未修改正式版 ACL。

- 输入包 `meow-resident-aarch64.tar.gz` 的 SHA-256 为 `8d86dbc493af39427a01d1e1653ac203a44d65adec9a5271c53dab40dece0846`。下载链路走网关、QUIC、已安装程序、HTTPS 源站，首个 64 KiB 块按字节比对。
- 测试端先放置 network-unsafe，再独立下达控制心跳暂停。两次都在保持网关连接时把活动流从 1 降至 0，确认已有下载关闭、新流被拒，转发计数分别在 2,169,746、6,279,505 字节保持 2 秒。每次解除后都重新完成 HTTPS 请求。移除 forward.enabled 后进程退出。
- 首次测试站点证书和 HTTP 响应不完整，设备保持远程暂停。修正服务器证书用途和 Content-Length 后通过，未关闭 TLS 验证。保护事件由测试标记触发，不能作为真实网络劣化测量。

从仓库根目录执行。缓存来源与校验清单见 [Linux 隔离环境](geo-linux-isolation.md)。按[安装手册](resident-forward-android.md)构建归档，独立核对安装器与包摘要。以下网关为测试可执行文件，使用 cargo 输出的确切路径。

```sh
export CC_aarch64_unknown_linux_musl=aarch64-linux-musl-gcc
export CXX_aarch64_unknown_linux_musl=aarch64-linux-musl-g++
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc
cargo test --locked --release --target aarch64-unknown-linux-musl -p meow-iroh --test standby_gateway --no-run
python3 -Bu deploy/resident/installed.py --cache "$ALPINE_CACHE" --package "$RESIDENT_PACKAGE" --gateway "$LINUX_GATEWAY"
```

## M5 绑定和运行

默认 `build.sh` 仍构建无 INTERNET 权限的待机演练版。提供 `M5_LAB_CA` 才构建独立包 `org.mewedge.standby.lab`，要求 ARM64、Android 14 以上及 ranchu 模拟器。测试应用不接受自定义网关、代理或目标。应用进程只在本次确认的非计费、已验证 Wi-Fi 上启动，接电且热状态低于 MODERATE，排除 VPN 和蜂窝。仅在通知允许后启动短时前台服务，120 秒自动停止。

1. Rust 在应用私有目录生成设备身份。触屏 Chrome 以临时账号在真实门户添加该标识，生成专属邀请码。应用仅向本次证书对应的模拟器主机桥接端提交绑定，桥接端调用真实 billing/join，校验设备与网关，过滤钱包和报告令牌，附加隔离网关准入令牌。该桥接契约尚未接入正式部署系统。
2. 门户显示绑定的同一设备后强制重启应用，设备绑定仍在，网络授权需重新确认。用户确认并启动，退回桌面。通过系统服务记录检查前台状态，经指定网关和 Rust 宿主向固定源站下载，比对 64 KiB 内容。应用使用 process 级网络绑定，直到 Rust 运行时退出才解除。点击通知或页面的停止按钮均进入相同的停止流程。
3. 测试关闭 Wi-Fi，要求前台服务退出、既有流到达 EOF 或连接重置。网关读超时不能计作通过。通过系统默认网络记录确认模拟蜂窝接管，用两次 Android netstats 强制采样比较该应用 UID 在移动网络上的收发字节。重新开启 Wi-Fi 后必须重新确认，旧会话不能自动恢复。
4. 手动重启后重新下载并逐字节核验，再于长下载中手动停止。账号控制器退出前校验账本序号未变。清除本机绑定只删除本机凭据，仍需在门户单独撤销服务端授权。

| 最终一次实测 | 结果 |
|---|---|
| Wi-Fi 关闭至未再观察到前台服务 | 0.57 秒，包含 ADB 采样开销 |
| Wi-Fi 关闭至网关观察到旧流关闭 | 8.58 秒。首次通过时为 34.97 秒，联调版改为 8 秒空闲超时和 2 秒保活 |
| 模拟蜂窝为默认网络 | 本次切换窗口内应用 UID 收发合计增量 0 字节，非真实运营商流量证明 |
| 恢复及主动停止 | 未自动恢复，重新确认后校验文件成功。手动停止命令返回后约 0.08 秒网关读到关闭 |

首轮原生启动暴露了 JVM 上下文未初始化问题，现已在启动端点前注册应用级全局引用。手动停止时主动关闭端点。突然丢失网络时，远端仍可能等待空闲超时，服务退出时刻与网关关闭时刻分别记录。

### 复验方法

使用 JDK 21、SDK 36、Build Tools 36.0.0、NDK 27.3.13750724、Rust aarch64-linux-android 目标和 OpenSSL 3。准备独立的 MewEdgeLab16 模拟器，使用单独的 ADB 服务和端口，开启已验证的 Wi-Fi、模拟蜂窝和电源。设置 ADB、ANDROID_ADB_SERVER_PORT、ANDROID_SERIAL、CHROME_BIN 及包含 playwright-core 的 NODE_PATH。脚本会清空该测试应用的数据并切换模拟器 Wi-Fi，仅能在专用模拟器执行。

```sh
set -e
umask 077
certs=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=lab -addext subjectAltName=IP:10.0.2.2 -addext basicConstraints=critical,CA:FALSE \
  -addext extendedKeyUsage=serverAuth -out "$certs/cert.pem" -keyout "$certs/key.pem"
sh android/standby/native/build.sh
out=deploy/controller/local/m5-foreground-0f68aedb
M5_LAB_CA="$certs/cert.pem" sh android/standby/build.sh "$out"
cargo test --locked -p meow-controller --test e2e_accounts --no-run
cargo test --locked -p meow-iroh --test standby_gateway --no-run
```

将上面两个本机测试可执行文件的路径分别设置为 ACCOUNT_FIXTURE 和 MAC_GATEWAY。确认是新建的专用模拟器，测试时保持回环端口 18080、18443、18444、18445 可用。

```sh
test "$("$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" shell getprop ro.boot.qemu.avd_name)" = MewEdgeLab16
"$ADB" -P "$ANDROID_ADB_SERVER_PORT" -s "$ANDROID_SERIAL" install --no-incremental -g "$out/MewEdge-foreground-lab.apk"
python3 -Bu android/standby/tests/foreground.py --certdir "$certs" --gateway "$MAC_GATEWAY" --controller "$ACCOUNT_FIXTURE"
```

验证结束后销毁本次私钥与临时环境。联调 APK 内只包含公开测试证书，原服务端私钥已清理，重跑需要重新签发并构建。不能用该 APK 连接灰度、正式账号或其他设备。
