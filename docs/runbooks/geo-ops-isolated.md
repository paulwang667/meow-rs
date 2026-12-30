# P3 本机运营对账台与账户演练

适用分支 `codex/geo-p3`。基于[地区出口试算](geo-review.md)和[隔离验收方案](geo-cross-region-devices.md)。只有 `demo` 和 `serve` 模式监听随机的 IPv4 回环端口。服务不连接灰度网关、不读取控制器钱包、不发布租约，无法执行积分结算。所有试算都使用脱敏或合成输入。

## 启动和复现

在 P3 工作树根目录运行以下命令。演练目录由当前用户独占，必须是绝对路径。首次使用空目录。

```bash
cargo build --offline --locked -p meow-billing --example geo_review
review="${CARGO_TARGET_DIR:-target}/debug/examples/geo_review"
lab="$(mktemp -d /private/tmp/meow-ops.XXXXXXXX)"
printf '%s\n' "$lab"
"$review" demo "$lab"
```

在浏览器打开命令输出的本机地址，输入该目录 `access.json` 中的 viewer 值。勿上传整个文件。页面提供账户分布、预扣流水、审批与风控存证、筛选、明细及 JSON 导出。查看凭证只保存在页面内存，退出时清空。点击刷新获取新快照。账户数据和外部导入的试算报告分别展示。

- `demo` 建立四个合成账户和一组释放、过期和风险冻结记录。只可在没有事件的目录中初始化。示例余额合计 4,000 分，冻结 1,000 分，可用 3,000 分。
- `serve` 使用空目录时仅建立四个无审批的合成账户。重启时以原目录运行 `"$review" serve "$lab"`，核验并恢复。每次启动重新分配本机端口，不要向外网转发。Ctrl+C 停止。
- 在“对账结果”选择单日样本，或导入一个日文件或连续七天的 JSON 数组，单次请求体最多 8 MiB。输入必须遵守[试算格式](geo-review.md)。页面显示每笔差异的追踪号、字段及试算和对账单两侧的值，单日最多展开 50 条差异，导出报告保留全部。单日样本从 Unix 时间零点开始。导入操作不会更新账户或覆盖存证。
- 每个角色使用独立的随机 Bearer 凭证，演练机本地管理员可以读取全部角色。文件权限不能替代生产身份认证、审批分权或外部可信存证。严禁提交演练目录、凭证、真实账户或未脱敏文件。

## 账户与存证接口

请求使用 `Authorization: Bearer <角色凭证>`。写请求为 JSON。账户别名限定为 sg-01、sg-02、jp-01、jp-02，每个账户初始持有 1,000 测试积分。接口只允许下列能力。客户端不能指定操作者、事件时间、任意调整余额或执行 capture、finalize。

| HTTP 请求 | 权限与结果 |
|---|---|
| GET /api/terms | 任一有效角色。查看协议原文和 SHA-256 摘要 |
| GET /api/accounts/{id} | 本人或内部角色。返回 balance、available、hold、pending、冻结工单、同意和审批序号 |
| POST /api/accounts/{id} | 使用下表命令。成功返回最新账户状态 |
| GET /api/overview | 仅 viewer。汇总账户、预扣状态与倒序存证记录 |
| POST /api/review | 仅 viewer。复用 day 和 week 的校验逻辑返回 matched 或 hold，输入不写盘 |

| 操作者 | 请求体示例 | 行为 |
|---|---|---|
| 账户本人 | `{"op":"consent","digest":"当前协议摘要"}` | 确认当前协议。返回 consent 序号 |
| approver | `{"op":"approve","consent":1}` | 核对同一账户的有效同意记录。返回 approval 序号 |
| gateway | `{"op":"reserve","trace":"T-01","points":100,"approval":2}` | 按有效审批预扣。重复同一未关闭请求不重复占用，金额冲突、余额不足或重放已关闭追踪号时拒绝 |
| gateway | `{"op":"release","trace":"T-01"}` | 全额释放，重试不多退。关闭记录不可用于新预扣 |
| 账户本人 | `{"op":"revoke"}` | 撤回协议同意，撤销审批并释放全部活动预扣 |
| risk | `{"op":"freeze","case_id":"R-01"}` | 冻结账户且可用积分归零，保留总额，撤销审批并释放存量预扣 |
| risk | `{"op":"thaw","case_id":"R-01"}` | 核对原工单再解冻。重新同意和审批后才可预扣 |

表中序号仅为示例，应从前一步响应读取。返回 401 表示未认证，403 表示操作不允许，409 表示状态或额度冲突，503 表示存储或时钟异常。后台使用既有 Ledger 的内存实现。预扣沿用默认风险上限，最长 30 秒。下一次读取账户、读取总览或变更账户时按服务端时钟清理过期预扣。释放时间为处理时间，原截止时间单独保存。跨 UTC 零点不自动清零。

## 重放和保护边界

事件文件 events.jsonl 包含单调序号、服务端 UTC 毫秒、账户、操作角色、命令、前序标记和 HMAC 校验码。协议摘要通过同意序号关联审批，审批序号再关联预扣。服务在同一把锁中校验权限、调用隔离账本并同步持久化。独占文件锁防止第二个进程同时写入。head 原子保存最后一条记录的校验值。记录损坏、尾部缺失、时钟倒退、日志写入异常均停止相关操作。单批最多 20,000 条事件，接近上限时结束批次并保留证据。

演练目录应为 0700，内部文件为 0600。seal.key 独立于 access.json。若写盘中断导致日志与 head 不一致，保留原目录进行人工复核，不能删除记录或手改 head 后放行。该机制无法防范掌握本机密钥的管理员改写整套状态，或整个目录连同 head 一起回滚。生产接入仍需独立密钥托管、异地只追加审计、授权账户绑定及业务审批。

## 隔离回归

```bash
bash scripts/check-geo-review.sh
bash scripts/check-geo-lab.sh
python3 -B scripts/check-geo-account.py "$review"
node crates/meow-billing/examples/geo_review/ops/browser-test.cjs "$review"
```

最后一项需要 Node 可解析 playwright-core 并通过 CHROME_BIN 指向可用的 Chrome 可执行文件。使用临时目录和无头浏览器，保留桌面和移动布局截图，不需要真实手机。HTTP 脚本在新目录连续启动三次，在中间完成两次进程重启，检查并发预扣、冻结恢复、解冻后旧授权拒绝及开关状态。浏览器与 HTTP 脚本均关闭自己启动的服务。

[账户与日志逻辑](../../crates/meow-billing/examples/geo_review/ops/mod.rs) · [本机 HTTP 入口](../../crates/meow-billing/examples/geo_review/ops/http.rs) · [运营页面](../../crates/meow-billing/examples/geo_review/ops/index.html) · [跨日处理](../../crates/meow-billing/examples/geo_review/week.rs)
