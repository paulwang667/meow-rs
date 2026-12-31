# Linux 隔离部署与跨虚拟机验证

2026-12-31 北京时间 · P3 基线 `f2e386eb` · [部署包与摘要](geo-standby.md) · [实机准入](geo-cross-region-devices.md)

**本机 Linux 演练通过，跨地区实机验收仍为 HOLD。** 复用了同一台 Apple Silicon Mac 的 Docker Desktop 和 Virtualization.framework。现有远端别名中，cluster 与 vsdev 连接超时，test 依赖的本机连接程序不可用。没有借用 P1 主机、其他项目主机或手机承担测试角色。

多角色联调已新增[五容器 Compose 演练](geo-compose-isolation.md)，覆盖独立收集器、实际停启观测站、暂停和恢复取证。

## 按验证目标选择环境

| 目标 | 环境 | 本次结果 |
|---|---|---|
| 日常复验 Linux 打包、文件权限、证书及账本约束 | 单个断网 Docker 容器，站点为独立进程，通信走回环 | 通过。错误证书被拒，单站无法确认，双站合成证明 1 份，直接回声 2 次，网关重启后身份稳定，3 个写接口拒绝，WAL 未变 |
| 验证不同内核的网络栈、独立凭据和站点服务故障 | 每轮新建 4 台 Linux 虚拟机，每台 2 vCPU、640 MiB，核对 4 个不同的 boot ID | 单站失效和双站正常各通过 1 轮，每轮结束全数关机 |
| 确认真实 SG / JP 出口、独立故障域与端到端流量 | 已授权、与 P1 隔离的异地设备和站点 | 未测。同宿主虚拟机无法提供两地公网证据 |

同一 Docker Desktop 引擎的容器共享 Linux 内核。优先用 Docker 快速复验，只在需要独立内核时运行四机测试。两个环境均使用 Alpine 3.22 arm64，运行已校验的 Linux x86_64 musl 探针与只读账本。虚拟机内核为 6.12.123-0-virt，通过系统 Linux Rosetta 运行 x86_64 程序。原生 x86_64 Linux 主机仍待验证。

## 四机拓扑与断言

- hub 持有隔离账本、收集器和合成测试源。gateway 单独持有临时网关密钥及 ingest 凭据。cp、www 分别对应 SG-O、JP-O 槽位，各自持有站点服务证书及独立的回传客户端凭据。角色名称不代表实测地理位置。
- 三对虚拟网卡各用一条本机 Unix 数据报链路连接 hub 和对应角色。测试地址仅在来宾内使用。无桥接、NAT、默认路由或宿主用户目录共享。IPv4 转发关闭，业务检查降权到 UID/GID 65532。hub 内的收集器与账本共用来宾和账号，未验证二者独立系统账号。
- 两个 Rust 程序保留回环限制。测试适配器仅连接相邻来宾上的指定账本端口，端到端 TLS 校验保留。错误凭据返回 401，持有效 ingest 凭据调用 reserve、finalize、release 均为 403。网关启动两次身份一致，v1 授权为空，v2 返回 `geo_disabled`，边缘连接为 0。账本计数器与 WAL 摘要均未变化。
- 观测使用测试 HTTPS 适配器和包内 Monitor。站点从 TCP 对端取得来源，忽略伪造来源头。收集器按 mTLS 证书和对端地址复核站点。错站票据和重放均被拒。每个可用站点由 hub 直接完成 32 字节回声及 EOF，未经过网关转发。

| 场景 | 可用站点 | 配对数 | 地区 | 候选 | 路径导出 / 调度 / 积分 | 账本 |
|---|---:|---:|---|---|---|---|
| www 来宾在线，观测端口拒绝连接 | 1 | 0 | 空 | 否 | 全关 | 未变 |
| 两站正常，目录为 SG 合成样本 | 2 | 1 | SG | 是 | 全关 | 未变 |

两轮独立启动，未测已确认后的站点中断、跨公网切换或物理宿主故障。合成结果不得填入实机表。

## 离线复跑

从 P3 工作树根目录执行。[入口](../../deploy/controller/geo-lab/linux/run.py)只接受本批固定归档、清单及 [Alpine 摘要](../../deploy/controller/geo-lab/linux/alpine.sha256)。本机缓存与归档都在 Git 忽略目录。恢复缓存时按清单取 Alpine v3.22 的 `releases/aarch64/alpine-minirootfs-3.22.8-aarch64.tar.gz` 保存为 `root.tgz`，其余取 `main/aarch64/` 下对应文件保存到 `pkgs/`。换包时单独审核新摘要，不从待验包自动更新信任值。

```bash
bash scripts/check-geo-lab.sh
runner=deploy/controller/geo-lab/linux/run.py
cache=deploy/controller/local/vm-geo-f2e386eb
kit=deploy/controller/local/geo-standby-961d14ba/linux-x86_64.tar.gz
python3 -EsB "$runner" docker --cache "$cache" --kit "$kit"
python3 -EsB "$runner" vm --cache "$cache" --kit "$kit"
```

- Docker 需要已有的本机 desktop-linux 引擎和 x86_64 执行支持。只复制清单列出的构建输入，离线从 scratch 构建，无端口或卷映射。运行时禁止联网、丢弃 capabilities、只读根目录，仅使用临时目录。正常结束移除容器和临时镜像标签，不清理共享构建缓存。
- 虚拟机需要 Apple Silicon、Swift 编译器、系统虚拟化能力、已安装的 Linux Rosetta 和支持 `req -addext` 的 OpenSSL。临时编译、签名启动器，每轮独立生成凭据并分角色注入内存盘。正常退出销毁临时目录，无常驻服务。失败时检查退出码和各角色 TEST_PASS，缺任一项不得记录通过。
- 本轮日志在缓存目录的 `final-docker.log` 和 `final-vm.log`。回归测试中观察器 30 项、实验室 28 项全部通过，含归档篡改、内核篡改、构建文件白名单及拒绝远端 Docker 上下文的检查。

## P1 与现场缺口

10:17:51 和 10:20:22 两次只读复查，P1 保持 OBSERVING，样本 2611 → 2616，最大间隔 30 秒，待复核项为空。观察服务和三个定时器均 active，未导出路径。末次 SG 候选 231 份证明、SG 见证 232 份，另一台离线。未改灰度配置，未触发收尾。

实机批次维持基础设施 0/36、角色 0/4、路径 0/12、交付 0/1000。后续需要专用网关和隔离账本主机、独立 SG-O / JP-O、已确认的日本出口及现场 ACL 和时钟核验。真实跨区流量、家庭宽带和 Android 真机仍未验证。按[现场清单](geo-cross-region-checklist.csv)另行验收。P1 七天观察结论和调度放行独立处理，积分结算继续关闭。
