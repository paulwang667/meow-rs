# P1 常驻协同目录与正式账户验收

2026-12-31 UTC · P3 基线 `be5e2b39` · [客户端恢复说明](iroh-durable-collaboration.md) · [服务文件](../../deploy/controller/collab/)

目录服务升级、受控重启及异网实测见[跨网络协同与恢复](iroh-cross-network-recovery.md)。下文保留首次部署记录。

## 入口和范围

使用[协同门户](https://cp.ai4opc.com.cn/portal/collab)的设备页，在当前 Mac 已授权的 P1 账户下为每台设备单独签发关联码。面板中门户地址填写 `https://cp.ai4opc.com.cn`。双方确认指纹，选择对方，分别允许收件及电脑执行。重启后要重新签发关联码。设备互信和历史恢复不会授予无人值守执行权。

本次只准入当前 Mac 所属账户。原 `/portal` 和原控制器保持不变。P1 Nginx 在现有 TLS 虚拟主机中增加两个精确匹配。独立页面由原门户模板与协同组件生成，登录、配对、注销走原控制器。只有 `POST /api/v1/account/collab-directory` 通过 Unix 套接字交给常驻目录服务。文件和缩略图任务走局域网 iroh，不依赖 Mac 上的反向隧道或临时账户控制器。

## 部署与维护

1. 从 P3 构建静态 Linux x86_64 二进制。Mac 交叉编译使用项目已有的 musl-cross。按版本单独暂存包，勿把账号摘要、设备凭据、测试签名或控制器数据放进仓库。

```sh
export CC_x86_64_unknown_linux_musl=x86_64-linux-musl-gcc
export CXX_x86_64_unknown_linux_musl=x86_64-linux-musl-g++
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc
cargo build --release --locked --target x86_64-unknown-linux-musl \
  -p meow-billing --features collab-directory --bin meow-collab-directory
out=$(mktemp -d)
python3 deploy/controller/collab/package.py "$out" \
  "${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/meow-collab-directory"
```

2. 比对上传前后的 SHA-256。部署根为 `/opt/meow-collab`，独立静态文件为 `portal.html`。在其下的 `root` 中安装 `directory` 可执行文件，建立空挂载点 `billing`、`state`、`socket`。将指定账户 owner_id 的 SHA-256 十六进制摘要写入 `root/owner.sha256`，只允许 meow-controller 用户读取，权限 0400。先确认唯一活动账户匹配。专用状态目录 `/var/lib/meow-collab` 归该用户，权限 0700。
3. 服务单元放在 `/etc/systemd/system`。独立进程复用控制器 Unix 用户，使用单独的根目录、私有网络与 AF_UNIX 限制。只读挂载控制器 billing 目录，程序按请求读取 accounts.json，验证协议、会话撤销、过期、配对类型和准入范围。服务只持久化自己的 `trust.json`，与控制器内置目录分开。不要同时运行两个目录写入者。未来若启用内置目录，需迁移或重新确认互信。当前只读挂载覆盖整个 billing 目录，面向更多账户开放前应缩小到专用授权数据源。
4. 首先启动独立单元，验证 www-data 经 `/run/meow-collab/api.sock` 匿名请求得到 401。将 locations.conf 安装到 `/etc/nginx/meow-collab.conf`。备份原站点，只有 cp 的 TLS server 增加一行 `include /etc/nginx/meow-collab.conf;`。保留原限速和 TLS 设置。执行 nginx -t，平滑 reload，确认两个页面 200、错误授权 401 后启用开机启动。没有重启主机或 P1 控制器。
5. 回滚时仅删除上面新增的 include 行，检查差异并执行 nginx -t、平滑 reload，再停用独立单元。保留互信状态供后续恢复。现场已验证剔除新增行后的配置与 `/opt/meow-collab/site.before` 逐字节相同，未执行在线回滚或服务器重启。

| 常驻文件 | SHA-256 |
|---|---|
| directory | `a125e0f635cc8b01979c4c8b563eaa1dfde36defc0ed4e5da0ce39461e57ef10` |
| portal.html | `ff4eabbeea728ea8c7e90e5b56db4aea02fe7c9f2de406576ac71f93c67c20c5` |

## 联调记录

- 09:12 至 09:13，Mac 直连 P1 原门户 12 次，全部返回 200，证书校验成功，耗时 3.09 至 3.81 秒。09:25 再测原门户和协同页分别为 3.10 和 3.66 秒。未持续模拟网络中断。
- 先跑 Mac 双进程，再跑红米 22101317C 与 Mac。每轮由当前 Mac 的已授权设备向 P1 申请两次配对，使用两个独立浏览器会话登录，经门户签发一次性关联码。复验使用 [真机准备步骤](iroh-device-panel.md)和 `COLLAB_P1=paired-owner COLLAB_RESTART=1 node scripts/check-iroh-panel.cjs`，取消设置 COLLAB_FIXTURE 和 COLLAB_PILOT_PORT。该模式会产生真实的配对和登录审计记录，仅用于授权账户与独立试验包。
- 红米发起合成图片缩略图任务，在手机端验证返回预览宽度 320。双向分别发送 2,097,187 字节的不同样本，各在 524,288 字节处暂停。强制结束并重启两个试验进程，重新签发关联码，验证身份未变、互信恢复、先前任务已归档，双方从原偏移续传且内容逐字节一致。此次未重复系统文件导出。
- 两侧主动撤销，服务端互信条数由 2 回到 0。两轮共四个新会话均已退出，旧访问令牌调用账户接口返回 401。核验 APK 摘要后卸载，清理专用 ADB、临时包和签名。未替换 Mac 日常客户端。
- P1 观察、控制器 PID 均未变，观察计时器活动。09:25 样本仍为 geo_shadow，输入新鲜、无目录错误，v1 和 WAL 未变。未开启地区调度或积分结算。M4 连续运行 14,457 秒，完成 1,599 次校验，七日观察继续。
