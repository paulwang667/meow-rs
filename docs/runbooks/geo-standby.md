# SG / JP 专用网关、双站与隔离账本准备

2026-12-30 · [实机验收方案](geo-cross-region-devices.md) · [批次与客户端联调](geo-cross-region-lab.md) · [验收清单](geo-cross-region-checklist.csv)

> 2026-12-31 更新　[Linux 容器与四台虚拟机演练](geo-linux-isolation.md)已通过。下文保留 12 月 30 日的本机记录。跨地区实机批次仍为 HOLD。

本阶段只做部署前检查。所有监听都在 127.0.0.1 随机端口，入口仅供一次性本机演练。不得把本包作为公网服务或修改监听地址上线。正式现场仍缺已授权主机、专用凭据、真实目录和安全组复核。保持调度、路径导出、检查入口和积分结算关闭。

## 组件与验证边界

| 角色 | 本包执行的检查 | 现场独立准备 |
|---|---|---|
| gateway | [Rust 探针](../../crates/meow-iroh/examples/geo_gateway_probe.rs)使用真实 IrohGateway 和临时私钥，QUIC 仅绑定回环，关闭中继，空准入名单。仅通过指定证书查询隔离控制器，禁止代理和重定向 | 独立测试实例、专用网关 ID、单独托管的密钥和 ingest 凭据。管理面只允许获准人员访问，无公网代理或通用调度接口 |
| ledger | [只读程序](../../crates/meow-controller/examples/geo_readonly.rs)启动控制器的真实计费运行时及 TLS 1.3。强制新建 WAL，只允许 v1/v2 授权 GET，不挂载其他业务路由或运行结算任务 | 独立控制器、受控 HTTPS、独立存储卷、账户密钥及只读复核权限。禁止挂载 P1 配置、授权、WAL 和归档副本 |
| collector | 在独立进程核销双站票据。只打包现有 Monitor 的核销及观察方法，去掉现场采集程序、服务入口和路径导出实现 | 私有回传地址、按站绑定证书、独立目录和时钟。核对固定目标、目录版本、事件留存和来源冲突处理 |
| SG-O、JP-O | [分站进程](../../deploy/controller/geo-lab/station_node.py)各自持有 HTTPS 服务证书、回传客户端证书及单独事件文件。回声只接受 32 字节及 EOF。站点取 TCP 对端，不采信转发头 | 两地独立主机、网络、故障域及 HTTPS 和回声端口。只允许授权测试源，禁止共享反向代理。现场须验证真实来源、限流、私有回传、轮换与停用 |

包中 cp 与 www 只表示核销协议的两个站点槽位，分别映射 SG-O 和 JP-O。程序不连接 P1 域名。所有角色共用一台机器和系统用户，分别使用临时目录及子进程，单次网关探针完成后退出。独立进程不能证明跨站隔离、操作系统账号隔离或公网连通。网关不接收实际设备流量，双站回声由演练程序直接发送。位置由合成 SG 样本提供，未验证 JP 公网出口。

## 生成和复验

在 P3 工作树根目录使用已有的 Rust 离线缓存、Python 3.10+、支持 req -addext 的 OpenSSL 和回环套接字权限。使用干净终端，运行器拒绝继承 MEOW_ 服务环境变量。不要停用或重启当前灰度服务。构建输出路径遵循 CARGO_TARGET_DIR。

~~~bash
bash scripts/check-geo-lab.sh
# 不传目录则退出后清理演练包。传入新目录会保留无凭据包
bash scripts/check-geo-standby.sh deploy/controller/local/standby-macos-new

# macOS 上通过本地 musl 交叉工具链只生成 Linux x86_64 包
bash scripts/release/cross-build-linux-musl.sh --geo-standby \
  --out-dir deploy/controller/local/standby-linux-new
~~~

构建输出 kit_sha256 为 manifest.json 的摘要。单独保管可信摘要和包归档摘要。包只含两个对应平台的程序、角色说明和 Python 模块。临时密钥、证书、设备样本、WAL 和日志都在包外创建，并随演练结束清理。禁止向包内添加审批文件、真实凭据或其他附件。

已获得受控隔离环境后，先从独立渠道核对归档摘要，使用普通用户解包，保留私有权限。在已有可信仓库的构建机上可运行第一条检查，运行机复验只需第二条，不依赖源码树。kit 指向解包目录，digest 使用另存的清单摘要。不要从未核验的归档中加载验证程序。

~~~bash
python3 -B deploy/controller/geo-lab/standby.py "$kit" --verify "$digest"
python3 -EsB "$kit/runner/drill.py" "$digest"
~~~

退出码必须为 0。输出必须显示 scope 为 loopback，real_paths 为 0，dispatch、credit、export 均为 false。演练不生成现场通过记录。失败时先停本批子进程，保留脱敏错误和摘要，清理专用临时目录后重新生成独立批次。禁止用关闭证书检查、放宽准入或复用旧账本的方式重试。演练无安装步骤，无需修改 systemd、反代、数据库或路由。

## 现场复核顺序

1. 先按 [roles.csv](geo-cross-region-lab.md#采集前先核对四个角色) 复核四个角色。任何一台待核实的服务器或同机站点均不能写 PASS。新批次自带 infrastructure.csv，旧批次可在确认目录后运行一次下列初始化命令。已有文件会拒绝覆盖。
2. 分离管理、核销和业务权限。现场核实独占 ingest、只读授权地址、v1 初始集合、隔离 WAL、专用凭据与测试账号。网关与控制器双方独立计算高熵 ingest 凭据的摘要，比对后只保留摘要。核实不存在灰度目录挂载、共享服务账户或旧试点审批。
3. 由各站分别出具主机与网络复核引用、独立故障域、固定目标、服务证书和私有回传客户端证书指纹。按站核对来源 ACL 与回传绑定。复核维护窗口内的时钟差不超过一秒。确认无读取或修改 P1 的权限。
4. 在独立实例核对查询前后 v1 集合与 WAL 的摘要和增量计数。仅在获准环境执行测试，遇到错误地区、源站冲突、凭据复用、任何新增预扣、结算或账本漂移即停批。封存该批证据，撤销本批凭据和专用端口规则，禁止回写灰度。恢复前重新复核。
5. 匹配批次填入各项 value 和 review_ref，执行 --infra。ref 只接受匿名引用，sha256 使用 64 位小写十六进制，证书指纹按叶证书 DER，WAL 按原始文件，v1 按[基线算法](geo-shadow-canary.md)。开关填实测 true 或 false，计数填实测增量。不得填写口令、真实地址、私钥或模拟结果。HOLD 退出 2，REVIEW 仅代表可供人工复核。该命令与路径及矩阵各自独立，P05、P06 还须人工核对原件。任何阶段都不自动开放流量。

~~~bash
# 仅限确实缺少表格的旧批次
python3 -B deploy/controller/geo-lab/check_batch.py "$batch" --init-infra
# 日常复核只运行这一条
python3 -B deploy/controller/geo-lab/check_batch.py "$batch" --infra
~~~

## 本次隔离结果

2026-12-30 北京时间。远端 P3 基线 961d14ba，以下演练使用基线之后工作树中的本地改动。未合并 main，未部署灰度。

- macOS ARM64 实跑。站点分别使用不同 HTTPS 证书和回传身份。只起 SG-O 时无法确认地区，双站形成一份模拟证明，错误站点和票据重放均被拒绝。双站分别完成一次 32 字节直接回声及 EOF，事件编号不同。无路径导出。
- 临时网关以同一密钥跨两次重启复核，身份不变，准入和 v1 授权均为空，v2 返回 geo_disabled。错误证书、随机凭据和控制器 viewer 凭据无法通过 ingest 校验。持有效 ingest 凭据的 reserve、finalize、release 请求均返回 403。
- 新账本下一序号为 1，分录、预扣、结算和积分增量均为 0。退出时全量计数器及 WAL 摘要不变，再次使用同一个账本目录时启动失败。原观察服务单测 30 项、实验室 24 项及两个 Rust 示例的 Clippy 均通过。
- Linux x86_64 musl 交叉构建与 ELF 静态依赖检查通过，未在 Linux 主机执行。两个系统的无凭据归档均解包后复核清单。当前包仅供隔离验证，不可直接部署为异地观测服务。
- 本地保留目录为 `deploy/controller/local/geo-standby-961d14ba/`，不纳入 Git。归档校验见同目录 SHA256SUMS，清单摘要见各平台同名 JSON，演练结果见 macos-report.json。目录名标识起始基线，复现需本轮代码。

| 平台 | 归档 SHA-256 | 清单 SHA-256 |
|---|---|---|
| Linux x86_64 | `82ec4a078787b89011ed4244c3ad22abae0ecaf8e6659b592c621d04128e57c9` | `81a3a1b4e11cc50b773b8a8c10bccfab3220529753f1852a3abf4b43b3301096` |
| macOS ARM64 | `e37281356df84ddba4047d61c39fbea1a4e0380838b88a2ecef18b0c1031e9dc` | `e4cbdc4be21cc4681bc8e9750940fcb0a5278ad62f17e3bd1814bbbce51182b8` |

18:17:37 至 18:27:52 只读复查，P1 样本从 510 增至 532，最大间隔 30 秒。两次均为 OBSERVING，待复核列表为空，观察服务和三个定时器均 active，未导出 P2 路径。末次只有 SG 候选和 SG 见证各 47 份证明。未经本批核实的设备不计入已准备角色。

原实机批次仅新增空白基础设施表，四张原表的 SHA-256 一致。基础设施 0/36、角色 0/4、路径 0/12、交付 0/1000，维持 HOLD。没有已核实的 JP-B、独立 SG-O 和 JP-O 或专用远端网关与账本。系统账户、跨主机通信、现场 ACL、目标时钟、真实费用和出口均未实测。P1 收尾与后续授权独立进行，调度和积分继续关闭。
