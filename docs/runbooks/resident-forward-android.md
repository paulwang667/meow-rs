# M4 常驻设备定向转发与 M5 Android 待机演练

2026-12-31 · P3 基线 `b9f5fdfb` · [实施计划](../specs/edge-device-expansion-plan.md) · [默认待机版](household-resident.md)

本页记录首轮隔离试验。后续安装包运行与联网测试版见 [M4 / M5 前台转发联调](resident-android-live.md)。未向 P1 部署，未启用正式主备接管、地区调度或积分结算。门户把常驻健康心跳与网关连接、活动流分开显示。健康心跳不能证明设备可用或取得出口资格。

## M4 构建及安装

默认构建保留纯监测。需要 Linux musl 目标、对应的 C/C++ 交叉工具链和离线依赖缓存。以下命令在仓库根目录运行，包内不带身份、控制器地址或准入凭据。

```sh
set -e
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
for cpu in x86_64 aarch64; do
  upper=$(printf '%s' "$cpu" | tr '[:lower:]' '[:upper:]')
  env "CC_${cpu}_unknown_linux_musl=$cpu-linux-musl-gcc" \
      "CXX_${cpu}_unknown_linux_musl=$cpu-linux-musl-g++" \
      "CARGO_TARGET_${upper}_UNKNOWN_LINUX_MUSL_LINKER=$cpu-linux-musl-gcc" \
      cargo build --release --locked --offline --target "$cpu-unknown-linux-musl" -p meow-resident --features forward
done
out=deploy/controller/local/geo-m4-forward-b9f5fdfb
python3 -B deploy/resident/package.py --target "$CARGO_TARGET_DIR" --out "$out"
(cd "$out" && shasum -a 256 -c SHA256SUMS)
sh deploy/resident/test_install.sh
python3 -B deploy/resident/test_package.py "$out" --forward
```

1. 从受信任的独立渠道核对安装脚本和对应架构压缩包的摘要。同目录 SHA256SUMS 只能校验一致性，尚无正式签名分发。安装依赖 sh、sha256sum、awk、tar 和 mktemp。
2. 在可信的空测试根目录演练。设置 `root=$(mktemp -d)`，按架构选 `archive="$out/meow-resident-aarch64.tar.gz"`，将受信摘要设为 `digest`。运行 `sh "$out/install.sh" install openwrt "$root" "$archive" "$digest"`。小主机将 openwrt 改为 systemd。脚本不创建用户、不覆盖配置、不启用或重启服务。
3. 升级先停服务，重复安装。上一对程序和服务模板保留为 .previous。失败后保持停机，在同一根目录运行 `sh "$out/install.sh" rollback openwrt "$root"`，复核两个文件与配置后再手动启动。文件各自重命名，断电时不保证两文件一起切换。无前版时不支持回滚。真实主机仍须验证断电、存储写满、重启和服务管理器重载。
4. 测试包的 Docker 验证依赖 desktop-linux、OpenSSL 3，并使用临时身份、测试 CA、独立状态卷和无网容器。退出时删除该容器、卷和测试镜像。打包文件实测覆盖两种架构、两种服务模板的临时目录安装。升降版用两套模拟内容核对配置保留、错误摘要拒绝与回退。

## M4 授权和保护

- 单独创建无登录权限的 meowresident 用户和组，系统管理员控制 /etc/meow-resident 目录和开关。先确认服务停机。使用本设备独立入网得到的完整 edge.json，含设备、主体、归属、网关、设备令牌、协议版本、HTTPS 控制器及本机 key_path。安装可信根证书，内部 CA 使用 ca_cert_pem。edge.key 必须是匹配设备的 32 字节私钥。edge.json、edge.key、forward.json 均放在该目录，仅服务账号可读，使用 0400 或 0600，禁止符号链接。
- 默认仅放 enabled 标记，运行 `meow-resident check /etc/meow-resident/edge.json` 检查资源。独立确认试验授权后，准备 forward.json。只允许下列字段，示例为不可直接运行的占位值。

```json
{
  "owner_approved": true,
  "edge_id": "<本机标识>",
  "gateway_id": "<已登记的网关标识>",
  "gateway": "<经授权的网关 IPv4>:<端口>",
  "target": "<经授权的目标 IPv4>:443",
  "admission": "<本次测试的准入令牌>"
}
```

- 定向转发需同时存在 enabled 和 forward.enabled。以服务用户运行 `meow-resident check-forward /etc/meow-resident/edge.json` 做离线预检。它不能验证网关在线、凭据时效和真实授权关系。确认专用测试端点后才手动启用服务。运行入口为 `meow-resident run /etc/meow-resident/edge.json`。不做目标 DNS 解析、网关发现或中继回退。目标仅限通过严格 ACL 的固定 IPv4 和 443 或 8443 端口。QUIC 接收窗口 2 MiB，最多 8 条并发业务流。
- systemd 以 /run/meow-resident 存状态、/var/lib/meow-resident 存配额。OpenWrt 使用 /var/run/meow-resident 和可写持久卷 /mnt/meow-resident，挂载核实后人工放置 quota-storage 标记。标记本身不能证明挂载可靠。撤销时先停服务、移除转发标记，必要时撤销设备和网关凭据。运行期每秒检查标记和配置变化，变更后退出当前会话。
- 设备在首次有效控制心跳前保持暂停。每秒采样一次。负载达到逻辑核数时，上下行分别限到 64 KiB/s 并保留更低的用户限额。连续 3 次繁忙暂停。可用内存或可见 cgroup 余量低于 64 MiB、首温区达到 80°C、内存或负载不可判定时暂停。无温度传感器时无法判定过热。运行目录的 network-unsafe 由外部监测写入，尚未自动采集家庭网络延迟。连续 10 个正常样本解除资源暂停，其他暂停和配额限制仍有效。

## 本轮隔离结果

按[七容器联调](geo-compose-live.md)分别复跑两个模式。两次均经真实网关、QUIC 常驻转发循环及私有 TLS 1.3 源站。每日 12 MiB、下载 2,048 KiB/s，旧下载中断、空闲长连接关闭、新流被拒，网关连接保留。表中时间包含心跳确认延迟，不能当作最后一个业务字节的停流耗时。

| 触发方式 | 活动流 | 暂停确认 | 确认后字节不变 | 恢复确认 | HTTP 206 起始偏移 |
|---|---|---|---|---|---|
| 门户家庭暂停 | 2 → 0 | 6.453 秒 | 1,928,240 字节，10.041 秒 | 9.997 秒 | 1,916,928 |
| 边缘端注入资源暂停 | 2 → 0 | 5.839 秒 | 139,987 字节，10.147 秒 | 9.949 秒 | 131,072 |

- 两次恢复均取得新双站证明，逐字节核对 8,388,608 字节成功。隔离账本 WAL 未变化，预扣、结算与释放均拒绝。家庭暂停首次在无证书负测中遭遇连接重置，未计入通过。保持原证书检查，再建环境复跑通过。
- Compose 使用测试专用内网目标、临时身份和心跳桥。备机心跳为合成数据，资源事件由测试端注入。未将内网例外加进发布程序。两架构打包程序另在无网容器实跑，验证缺授权拒绝、32 MiB 低内存和控制器离线时暂停、8 流上限、零转发。空镜像需准备 CA，状态采集使用独立可读卷。
- Rust 复验覆盖 meow-resident 开启 forward、meow-iroh 库、e2e_admission 和控制器 e2e_accounts。门户测试见 [geo-products](geo-products.md)。尚未把完整安装包在实际 OpenWrt 和小主机上接入授权网关，未证明家庭网络 P95 增量 ≤10 ms、断电配额恢复或连续七日稳定。

## M5 Android 本机演练

1. 使用 JDK 21，ANDROID_HOME 下准备 Android 36 平台和 Build Tools 36.0.0。运行 `sh android/standby/build.sh deploy/controller/local/m5-standby-b9f5fdfb`。该脚本运行纯 Java 条件测试，生成临时测试签名的 MewEdge-standby-test.apk，并校验签名和权限。默认每次换测试签名，不作为升级包。
2. 测试仅在独立 MewEdgeLab 模拟器上进行。指定 ADB 可执行路径、ANDROID_ADB_SERVER_PORT 和 ANDROID_SERIAL，先在此模拟器安装 APK，再运行 `python3 -B android/standby/tests/emulator.py`。可将 M5_OUTPUT 指向已有截图目录。测试会模拟拔电、热状态和 Wi-Fi 开关，结束时恢复测试环境。
3. 前台页面需接电充电或满电，当前网络须为已验证的非计费 Wi-Fi，排除蜂窝及 VPN，热状态低于 MODERATE。用户确认本机及当前网络授权后手动开始。网络句柄改变、拔电、过热、退后台或手动停止都会清空本次确认。恢复条件不会自动开始。
4. Android 15 ARM64 模拟器通过上述中断与再次确认测试，网络句柄切换由 Java 测试覆盖。APK 仅申请 ACCESS_NETWORK_STATE，无 INTERNET 权限，不注册设备，不保存网络名，不转发。后续先做政策评审，再在三台授权备用机上验证前台服务、指定网络绑定和 Wi-Fi 转蜂窝贡献字节为零。当前未做真机、锁屏、热点、系统回收或持续在线率验收。
