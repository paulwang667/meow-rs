# P3 双站审计、账号隔离与灾难恢复

[钱包授权与审批](geo-wallet-review.md) · [中继和接收端](../../deploy/controller/geo-audit/mirror.py) · [账号检查](../../deploy/controller/geo-audit/identity.py) · [备份恢复](../../deploy/controller/geo-audit/recovery.py) · [服务配置](../../deploy/controller/geo-audit/systemd/)

独立托管、异地补齐和持续压测见[专项操作手册](geo-custody-failover.md)。

## 边界与启动顺序

适用于专用隔离控制器。只处理审批日志和审核摘要，不复制业务钱包、账户密钥、价格、用户凭证或交易 WAL 到审计接收端。不要对 P1 观察实例直接应用这些模板。地区调度及积分结算保持关闭。测试脚本仅使用合成数据。

| 所在端和账号 | 独占数据 | 允许的连接 |
|---|---|---|
| 主站 geo-controller | 账户密钥、控制器业务数据、审批目录 | 仅通过 geo-relay 组连接中继 |
| 主站 geo-relay | 本地 TLS 客户端私钥 | 验证控制器 UID，连接主站存证及指定异地接收端 |
| 主站 geo-witness | 主站独立 HMAC 密钥、凭证及链头 | 本机写入套接字 |
| 异地 geo-receiver | 接收端 TLS 私钥 | 接收指定客户端，连接异地写入套接字 |
| 异地 geo-witness | 另一套独立 HMAC 密钥、凭证及链头 | 本机写入套接字 |

1. 分别在两台已获授权的独立 Linux 测试机上预置审计二进制和 Python 3.10 以上环境。用 `cargo build --locked --offline -p meow-billing --example geo_witness --example geo_review` 构建对应架构版本。将程序和脚本部署到仅管理员可修改的 `/opt/geo-audit`。为控制器独立配置受限业务目录，禁用 P2 和积分功能。
2. 仅选用本站的 primary 或 offsite 文件。交由运维按站点安装 sysusers、tmpfiles、roles 清单。使用 `/etc/geo-audit/roles.json` 作为本站清单，确保其父目录可遍历，仅管理员可写。各私有目录 0700。新建服务用户不得获得额外管理组或登录权限。主站 controller.conf 仅适用于按专用账号配置好的隔离服务。不要更改已有业务服务的运行身份。
3. 两端独立执行首次初始化，按[基线流程](geo-wallet-review.md)以各自 geo-witness 身份运行。已有历史须核对最新撤回状态和可信外部检查点。禁止用空存证覆盖已有历史。服务运行前确保各自密钥独立托管。若迁移旧单文件，可在受限离线环境分别初始化两份存证，不把原始审批数据部署到接收站。
4. 主站使用 relay.json，异地使用 receiver.json，放在 `/etc/geo-audit/`。将文档示例 IP 改为已授权接收端的明确 IPv4 地址，接收端证书需有匹配的 IP SAN。两端仅安装自己的私钥、自己的证书和对端单张公有叶证书，私钥由对应用户持有，权限 0600。仅允许指定主站访问该 TLS 端口。TLS 1.3 双向认证及叶证书固定同时生效，换证前协调两端更新并复核。
5. 两端分别安装 geo-witness.service，异地安装 geo-receiver.service，主站安装 geo-relay.service。先启动异地存证与接收端，再启动本地存证与中继，最后启动隔离控制器。中继只允许系统账号配置中的控制器 UID，连接本地写入套接字时校验拥有者 UID。各服务通过 ExecStartPre 检查当前账号、私有目录和其他角色的访问权限。若检查失败请复核所有者、附加组和 ACL，不要通过放宽目录权限绕过。
6. 控制器的 `MEOW_GEO_WITNESS_SOCKET` 应为 `/run/geo-relay/review.sock`。配置成本地 writer.sock 只核验单站。控制器账号不应具有直接访问写入端的权限。验收时需要断开异地接收端，核实对账读取和审批被阻断，原钱包可查询。恢复前比较两端序号和链头。

## 一致性与故障处理

控制器先落本地审批记录。中继检查本地存证前序号和链头，通过双向 TLS 将 73 字节的检查或追加请求交给异地站点。异地确认后才追加本地存证，两站确认相同链头后才返回成功。任一端失败不返回部分成功。审批写入失败时本地对账服务停止继续读写，重启也要通过核对。读取失败时停止展示对账数据，不降级到本机结果。中继串行处理请求，连接积压上限设为 64，不能视为并发保证。

**这是同步确认流程，不提供跨站原子提交。** 超时后先停写，检查三份状态。仍在途的撤回须优先复核，禁止自动补发同意、删除尾部或修改链头。

- 两个凭证端一致且与审批日志一致时，核实请求是否已提交，再恢复服务。
- 若审批日志和异地已前进一条，本地存证还在上一条，停止控制器和中继，保留两个写入服务与远端接收端。在控制器账号下执行 `geo_review last-digest DIR ACCOUNT_KEY_FILE`，与异地独立确认的检查点及此前可信链头交叉核实。经授权后由中继账号执行下方一次性命令。它只在异地已确认目标、本地恰好落后一条且摘要匹配时向前追加，拒绝重复执行。
- 日志比两份凭证都新、缺少关键归档、密钥不符或多条分叉时，保留所有现场并进入人工裁决。不得擅自把旧审批恢复成有效授权。

```bash
python3 -I -B /opt/geo-audit/mirror.py /etc/geo-audit/relay.json \
  --finish "$APPROVED_SEQ" "$PREVIOUS_HEAD" "$APPROVED_HEAD" "$LAST_DIGEST"
```

## 双侧备份与恢复

在独立受控渠道保存已批准的 `序号:64位小写十六进制链头`。不得把待恢复目录自身输出当作最新可信检查点。每份密钥分开托管。审批目录和两个存证目录均须独立备份，备份介质另行加密。异地摘要无法重建已丢失的审批记录。业务账户、钱包 WAL 和控制器配置沿用各自恢复流程。

1. 停止相应服务并确认在途请求已处理。控制器账号使用 `geo_review checkpoint DIR ACCOUNT_KEY_FILE`，两处存证账号使用 `geo_witness verify DIR`，分别比对序号和链头。保留最新可信外部检查点。
2. 在每个角色的专用环境执行下方命令。ROLE 取 review 或 witness。KEY_FILE 为控制器原始账户密钥文件或该站独立存证密钥。备份目录不包含密钥。命令要求源目录私有且未锁定、目标路径尚不存在、文件集合符合约定，审批锁文件必须为空。校验失败的目标不得使用。
3. 恢复时分别提供各自受控的密钥副本，恢复到新目录，禁止在线覆盖。脚本校验签名、归档序号和指定检查点。遇到中途中断遗留的目录，保留排查并换新目录。仅在完成后才允许切换服务配置。
4. 保留一份独立的在线异地锚点。启动恢复后的本地存证及中继。在控制器停止时，以控制器身份运行 `geo_review checkpoint RESTORED_REVIEW ACCOUNT_KEY_FILE /run/geo-relay/review.sock`。两份本地备份即使相互匹配，也必须通过异地核验。若恢复异地站，则由主站及外部可信检查点反向核对。三份同时丢失或同时回滚时必须依赖外部保留的最新检查点。
5. 复核最新撤回与冻结、余额及预扣，再确认调度和积分未启用。未经二次授权不切换灰度。恢复点取决于最后一次完整可验证备份，本轮未给出生产恢复时间或数据损失承诺。

```bash
python3 -I -B /opt/geo-audit/recovery.py backup "$ROLE" \
  --source "$SOURCE" --dest "$NEW_BACKUP" --key "$KEY_FILE" \
  --pin "$APPROVED_CHECKPOINT" --binaries /opt/geo-audit
python3 -I -B /opt/geo-audit/recovery.py restore "$ROLE" \
  --source "$NEW_BACKUP" --dest "$NEW_RESTORE" --key "$ESCROW_KEY_FILE" \
  --pin "$APPROVED_CHECKPOINT" --binaries /opt/geo-audit
```

## 复验与容量

从 P3 工作树根目录执行 `bash scripts/check-geo-review.sh` 和 `bash scripts/check-geo-lab.sh`。设置 `MEOW_TEST_GEO_BROWSER=1`、Chrome 路径 CHROME_BIN 及可解析 playwright-core 的 Node 环境可启用浏览器验证。仅在测试入口使用同一 UID 的临时进程。部署入口拒绝共用账号和 root。

- 本机合成测试使用两个 Unix 存证进程、两套私钥、临时叶证书和回环 TLS。覆盖证书不符、断连、错误 UID、重复写入、停写锁、错误恢复密钥、篡改、旧备份回滚及单步补齐。先演练审批日志及主站存证同时回滚，由在线异地站拒绝旧版本。再用三份独立备份和对应的临时托管密钥，在新目录重建审批日志与两站存证，经外部指定检查点及回环双站核验通过。用主站密钥恢复异地备份被拒绝。
- 32 个主体分别完成配对、消费凭证签发、预扣、授权及双人审批。8 个并发读者各取 16 页，每页核对全部账户与预扣归属。两个相同冻结请求仅一个成功，两处存证最终各 97 条。三轮复测每轮 128 页，读取 P95 约 41–51 毫秒。仅为本机调试构建的回环样本，时间不含账号准备和审批。另测单主体 10 万条分录，两组结果不能叠加推算。
- 尚待真实 Linux 服务账号和 systemd、跨地域时延与断网、实际托管机构或硬件密钥恢复及跨机长稳压测。未接触 P1 灰度和生产账户。
