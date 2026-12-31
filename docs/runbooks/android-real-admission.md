# Android 真机准入与移动门户验收

2026-12-31 · P3 基线 `85edd9fa` · [实施计划](../specs/edge-device-expansion-plan.md) · [跨地区清单](geo-cross-region-checklist.csv)

后续独立试验包的[红米停流与恢复结果](android-real-transfer.md)另行记录。下文保留仅绑定阶段的范围。

**本次通过一台红米的离线待机与隔离绑定验收。仍禁止真机转发、地区调度和积分结算。** 测试对象为已授权的 Redmi 22101317C，Android 13 / API 33，ARM64。使用无线 ADB 定向操作。没有启动模拟器，没有修改手机网络、电池或浏览器设置。未操作其他设备。以下时间均为 UTC。

## 真机与门户

| 范围 | 操作 | 结果 |
|---|---|---|
| 离线待机 0.1 | 接电后使用已验证、非计费 Wi-Fi，温度正常。首次进入、授权启动、停止、重新授权启动、返回桌面再打开 | 首次按钮禁用。两次启动均进入正在待机演练，手动停止和离开页面均清除确认并禁用开始按钮。APK 仅声明读取网络状态。未拔电或切网 |
| 仅绑定 0.6-bind | 在本机 Chrome 的独立账户门户选择 Android，以手机公开标识生成专属码。手机读取协议版本，填码、确认并绑定 | 协议读取前确认禁用。真实测试控制器接受手机签名，门户重新加载后看到同一设备。响应的调度和积分标志均为假，无网关准入。未测试剪贴板写入 |
| 身份与注销 | 强制结束测试包进程后重开，先取消再确认注销 | 重开后保持同一身份。取消时仍绑定，确认后生成新身份。服务端仅一次绑定和一次注销。主机向隔离控制器提交旧凭据及零流量心跳，返回 401。账本序号未变 |
| 红米小米浏览器 | 仅在临时回环页运行门户源码，使用虚构数据、600 毫秒配对延迟和模拟 401。竖屏 393 × 691 CSS 像素 | 配对、首页、添加设备、显示绑定码和失效后均无页面横向溢出。双击发一笔配对，65 位标识被拦截，正确输入签发一次。会话过期后清除输入、余额与绑定码，页面显示结束提示。未请求相机 |
| 桌面 Chrome | Playwright 六项。含 320 深色、390 浅色、1280 宽屏、扫码模拟和相机拒绝 | 拒绝相机后可输入配对码。350 毫秒延迟重复提交只发一次。63 位、65 位及非十六进制输入均不请求签发。去掉首尾空格后接受完整 64 位标识。401 后需重新配对 |
| 独立控制器回归 | 更新门户后运行 `node scripts/check-geo-products.cjs` 和仅绑定 HTTPS 接口复验 | 本人多设备、限额、分组暂停恢复、主备预览、地区偏好和常驻客户端通过。重新签发 Android 码成功。错误身份、未授权注销、心跳、账户配对及错误 JSON 均在适配器拒绝，无准入头 |

修复前，桌面测试在两种窄屏下均记录到同一码发送两次请求，过长标识被截成合法长度后继续签发。修复后配对期间锁定提交和扫码，完成或失败后解锁。新设备输入不再截断，先校验再签发。仅绑定包最低系统改为 API 33，增加公开标识复制按钮和禁用态提示。独立转发实验包保持 API 34 及模拟器限制。

原生验收使用修复前的门户签发有效码，修订后在红米浏览器用模拟接口验收，真实控制器的签发和产品回归在本机另跑。未将两次运行合并成一次端到端记录。原生包和门户各自的回环映射均已移除，两个 APK 校验一致后卸载，复核包名均不存在，断开本次无线连接。

## 仅绑定复验

1. 在独立工作目录准备 JDK 21、Android SDK 36、NDK、ARM64 Rust 工具链、Python 3.11+、Node 和 playwright-core。设置 ANDROID_HOME、CHROME_BIN 和依赖路径。只使用本轮临时证书与签名。原生构建见 [构建脚本](../../android/standby/native/build.sh)。
2. 在 P3 工作树构建。ACCOUNT_FIXTURE 取 cargo 消息中 e2e_accounts 对应的可执行文件。先核验包名、版本、签名、权限和无服务声明。以设备所有者同意为前提，只在无同名包的已确认测试机上全新安装，不覆盖用户数据。

```sh
set -eu
umask 077
trial=$(mktemp -d)
unset M5_LAB_CA M5_BIND_CA M5_UPGRADE_FROM M5_TLS_STEP M5_SIGNING_LINEAGE M5_VERSION_CODE M5_VAULT_TEST
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=test -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
  -addext extendedKeyUsage=serverAuth -out "$trial/cert.pem" -keyout "$trial/key.pem"
export M5_DEBUG_KEY="$trial/trial.p12"
sh android/standby/native/build.sh
sh android/standby/build.sh "$trial/apks"
M5_BIND_CA="$trial/cert.pem" M5_BIND_ORIGIN=https://127.0.0.1:19467 \
  sh android/standby/build.sh "$trial/apks"
ACCOUNT_FIXTURE=$(cargo test --locked --no-run -p meow-controller --test e2e_accounts --message-format=json-render-diagnostics |
  python3 -c 'import json,sys; print(next(r["executable"] for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"]=="e2e_accounts"))')
python3 -Bu android/standby/tests/physical_binding.py "$ACCOUNT_FIXTURE" "$trial"
```

3. [主机脚本](../../android/standby/tests/physical_binding.py)只启动临时账户控制器、门户和回环适配器。输入手机的公开标识。脚本生成的一次性码保存在私有目录，禁止记录或分享。另开终端，使用已核对的 SERIAL 和脚本打印的 HOST_PORT 执行 `adb -s "$SERIAL" reverse --no-rebind tcp:19467 "tcp:$HOST_PORT"`。如端口被占用就停止，不替换原映射。不可运行面向模拟器的 foreground.py 操作真机。
4. 接电并确认网络、温度与授权，读取协议版本，使用私有文件中的码，60 秒内完成绑定并等待门户确认。120 秒内完成重开、核对身份、取消和确认注销。脚本核对旧凭据及账本。超时或失败需作废本轮，不能当作注销通过。
5. 成功建立映射后，无论通过与否均执行 `adb -s "$SERIAL" reverse --remove tcp:19467`。只移除本轮新装且匹配的测试包，清理本轮临时密钥和证书。不得清空全机映射或重启共享 ADB。

## M4、P1 与跨地区资源复核

- 06:48:29，M4 单次任务仍在运行，内部网络无宿主映射。已持续 5,042 秒，连续 557 轮，最大间隔 10.3 秒，常驻进程 RSS 5,152–7,216 KiB，文件描述符一直为 13。预计 2027-01-07 05:24 左右收尾。仍须按[七日验收条件](resident-seven-day-android-lifecycle.md)复核。尚缺物理断电、OpenWrt 和独立小主机。
- 06:48:23，只读核实 P1 状态 OBSERVING，3,201 个样本，最大间隔 30 秒，复核清单为空。服务和三个定时器 active，无路径导出。dbe0 为 SG 影子候选（282 次证明），8071 仅 SG 见证（284 次），6497 离线。2027-01-06 06:31:58 窗口结束后仍需人工审查。
- 现有授权别名中 cluster 和 vsdev 的 SSH 22 端口超时，test 缺少本机连接程序。cluster 仅有历史记录及离线库线索，未确认日本实际出网。不能用 P1 Mac 改线、同源灰度域名、手机或本地容器补齐独立角色。
- 使用 [check_batch.py](../../deploy/controller/geo-lab/check_batch.py) 复核既有实机批次。角色 0/4、基础设施 0/36、关闭调度路径 0/12、调度矩阵 0/1,000，四项 HOLD。没有把测试数据填入实机批次。

## 下一步与放行边界

1. 暂停模拟器专项。M5 目前一台完成基础准入，三台转发验收均未完成。另需两台获准真机及单独批准的真机转发版本。分别覆盖多 Wi-Fi、真实 SIM、拔电、热保护、锁屏、厂商回收、升级、撤销与长稳。红米未安装 Chrome，A6 仍缺 Android Chrome、iPhone Safari、实际扫码拒绝与弱网、人工可用性复核。
2. 优先取得经授权的 JP-B、SG-O 和 JP-O，落实独占测试网关、控制器与隔离账本。SG-A 须独立同意并复核。按[跨地区方案](geo-cross-region-devices.md)先核对时钟和角色，再做关闭调度下的双站三轮比对。缺一项继续 HOLD。
3. P1 到期或 M4 长稳通过均不自动开启调度。正式流量和积分结算继续关闭。
