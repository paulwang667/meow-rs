# 五容器地区观测与只读账本联调

2026-12-31 北京时间 · P3 基线 `3949d3cb` · [离线包](geo-standby.md) · [单容器与虚拟机演练](geo-linux-isolation.md) · [现场验收](geo-cross-region-devices.md)

**结论**　Docker Compose 实际停启第二站后，同一轮未过期票据可完成双站配对。暂停后当前证明清空，恢复必须重新取证。各阶段均未导出路径，调度与积分结算关闭。实机验收仍为 HOLD。

网关到边缘的实际 HTTPS 转发、门户远程暂停、旧连接停流与恢复取证见[七容器联调](geo-compose-live.md)。两种演练分开运行。

## 环境及通信路径

[启动入口](../../deploy/controller/geo-lab/linux/compose.py)根据[角色与网络配置](../../deploy/controller/geo-lab/linux/topology.py)在私有临时目录生成一次性 compose.yaml。使用本机 Docker Desktop 29.7.2、Compose v5.3.1 和已核验的 Alpine ARM64 缓存，运行原 Linux x86_64 musl 二进制。不同角色共享内核及无凭据镜像，各有独立容器、网络命名空间和内存临时目录。

| 内部网桥 | 成员 | 联调内容 |
|---|---|---|
| front | gateway、cp、www | 由网关容器内的模拟终端发起 HTTPS 挑战、观测和定长 TCP 回声。只允许对应测试源访问站点 |
| return | cp、www、collector | 两站以各自的 mTLS 客户端证书回传。收集器同时核验站点证书和回传 IP |
| ledger | gateway、ledger | 固定两端的测试连接保留 Rust 探针与账本的回环限制及端到端 TLS。查询 v1、v2 并验证写操作被拒 |

五个容器均使用 UID/GID 65532、只读根目录、禁止提权、移除所有 capabilities，无宿主端口映射、用户目录挂载或默认路由。三张网桥均为 internal。宿主用 docker exec 的标准输入交付每个角色独有的临时材料。网关与账本共享测试 ingest 凭据，收集器只收到试点令牌的摘要。凭据不进入 Compose 文件、命令行参数、环境变量或镜像。

启动时及重启 www 后核对运行实例、网络成员、IP、权限和挂载。五项容器内连接检查要求内核直接返回 ENETUNREACH。网关及账本不能直连收集器，两站及收集器不能直连账本。拒绝连接和超时均不算隔离通过。

## 复跑

从 P3 工作树根目录执行。缓存和归档路径见[准备步骤](geo-linux-isolation.md)。本机需要支持运行 x86_64 程序的 desktop-linux 引擎、Docker Compose、Python 3 和支持 req -addext 的 OpenSSL。预览只输出无凭据的 Compose 配置，使用 JSON 形式的 YAML。

```bash
bash scripts/check-geo-lab.sh
runner=deploy/controller/geo-lab/linux/compose.py
python3 -EsB "$runner" --render
python3 -EsB "$runner" \
  --cache deploy/controller/local/vm-geo-f2e386eb \
  --kit deploy/controller/local/geo-standby-961d14ba/linux-x86_64.tar.gz
```

每次运行使用随机项目名和唯一镜像标签。测试专用地址段为 192.0.2.0/28、192.0.2.16/28、192.0.2.32/28。网段冲突时停止，禁止通过接入现有业务网络规避。容器以 180 秒为生存上限，测试程序由入口脚本启动，单独执行 compose up 不能完成验证。

只接受退出码 0 和完整末行 JSON。入口会执行项目级 down、移除本次标签并检查项目容器及网络残留。若宿主进程遭强制终止，按日志首行项目名核对 Compose 标签，仅处理同一项目的资源，不清理整个引擎缓存。

## 实测记录

脚本用 Rust 网关探针产生的身份摘要绑定合成样本。www 先通过证书检查并正常退出角色进程，随后由 Compose 停止容器并确认停止。网关容器实际连接 www 失败后，读取收集器的当前判定。再启动同一 www 容器，使用同轮票据完成观测。

| 阶段 | 累计有效观测 | 累计配对 | 当前地区 | 候选 | 导出 / 调度 / 积分 |
|---|---:|---:|---|---|---|
| www 停止，只有 cp | 1 | 0 | 空 | 否 | 全关 |
| www 恢复，补齐同轮票据 | 2 | 1 | SG | 是 | 全关 |
| 模拟终端报告暂停 | 2 | 1 | 空 | 否 | 全关 |
| 恢复并重新双站取证 | 4 | 2 | SG | 是 | 全关 |

- 暂停返回 403 和 paused。累计配对数保留，当前证明为空。恢复后验证新证明编号与之前不同。
- 每个站点完成两次 32 字节及 EOF 的 TCP 回声。缺少客户端证书的回传在 TLS 握手阶段失败。伪造来源头无效，错站票据及重放均被拒。
- Rust 探针在首尾两次启动时身份相同，边缘连接数与 v1 授权为 0，v2 返回 geo_disabled。错误凭据返回 401，持有效 ingest 凭据的 reserve、finalize、release 均返回 403。账本退出前后计数器及 WAL 摘要相同。
- 本地运行日志保留在 Git 忽略目录 `deploy/controller/local/vm-geo-f2e386eb/compose5.log`。观察器 30 项，实验室 34 项测试通过。共享代码修改后还复跑了四台虚拟机的单站与双站场景。未留下本次容器、内部网络和镜像标签。
- P1 只读复查时间为 10:25:39、10:31:23。样本从 2627 增至 2640，最大间隔 30 秒，状态 OBSERVING，无待复核项，观察服务与三个定时器 active，未导出路径。末次 SG 候选 233 份、见证 234 份，另一台离线。

## 证据边界

网关查询和账本权限走实际 Rust 程序，站点适配器使用包内 Monitor。合成 SG 目录、模拟终端的暂停信号和站点回声不代表真实手机远程控制、既有连接停流、Iroh 业务转发或公网出口验证。容器共用同一宿主，未覆盖独立故障域、原生 x86_64 主机、家庭宽带及日本实际出口。实机路径新增 0，不将这些数据写入实机批次。P1 七天观察及调度放行仍需独立复核。
