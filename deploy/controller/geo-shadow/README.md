# 灰度出口位置核验（P0 / P1）

[策略与范围](../../../docs/specs/egress-location-policy.md) · [现场验收与限制](../../../docs/runbooks/geo-shadow-canary.md)

适用于此仓库灰度机的目录结构、服务名及 HTTPS 站点。仅 Python 标准库。独立于 Rust 控制器、网关和计费进程，不向授权接口写入，不读取客户请求做探测。只允许受邀设备。没有调度和计费开关，也不会随正式服务安装。

## 复现环境

1. 在本目录运行 `python3 -B -m unittest`。使用全新的灰度状态目录。若已有 `p0.json`、别名、配置或事件，先核对是否同一窗口，避免混入其他批次。升级同一窗口时保留以上文件。对照 `baseline.py` 确认本机路径、回环端口、CA、认证和 WAL 版本。
2. 建立无登录系统用户及组 `meow-geo`。将运行用的 Python 文件和 `countries.txt` 装到 root 持有的 `/opt/meow-geo/`，模式 0644。将本目录的 service 和 timer 文件装到 `/etc/systemd/system/`。执行 `systemctl daemon-reload`、`systemctl start meow-geo-baseline.service`，核对下述 P0 文件后启用 `systemctl enable --now meow-geo-baseline.timer`。若中途放弃，停用采集并删除本批次临时输入。
3. 建立 `/etc/meow-geo`（root:meow-geo 0750），安装 `directory.json` 和生成的 `config.json`（root:meow-geo 0640）。从现场最新 context 选出已核准、在线、有绑定、网关记录一致的试点别名。用当前 UTC 秒作为 start，end 严格为 start + 604800。gateway、binding、identity 均照抄 context 对应的摘要。配置结构如下，模板字段必须替换。

```json
{
  "geo_shadow": true,
  "gateway": "<gateway>",
  "start": 0,
  "end": 604800,
  "pilots": {
    "<alias>": {
      "identity": "<identity>",
      "binding": "<binding>",
      "token_hash": "<sha256 of token text>",
      "witness_only": false
    }
  }
}
```

每台探测机本地以 `secrets.token_hex(32)` 单独生成 token，交付给观察端的只有 `hashlib.sha256(token.encode()).hexdigest()`。文件 0600、父目录 0700。探测端配置只含 `token`、`identity`、`gateway`、`family`（4 或 6）、`end`、`witness_only`。后者在仅做见证的机器及服务器对应条目均为 true。严禁复制实际业务密钥或将配置加入 Git。配置变动需重启观察服务，旧票据和内存证明随之清空。

4. 将 `common.conf`、`nginx-cp.conf` 和 `nginx-www.conf` 装入 `/etc/nginx/mew-geo/`。备份站点，在 http 层声明一次 `limit_req_zone $binary_remote_addr zone=mew_geo_probe:1m rate=3r/s;`，在对应 HTTPS server 内分别 include 对应文件。先启动观察服务，再 `nginx -t && systemctl reload nginx`。只适用于直连源站、可信的 remote_addr 和 www-data 工作进程。新增 CDN、反代或 real_ip 配置必须复核来源边界。
5. 用同一 end 渲染一次性定时器。以 root 从本目录执行，检查观察与收尾两项状态。

```bash
set -eu
end=$(python3 -IB -c 'import json; print(json.load(open("/etc/meow-geo/config.json"))["end"] + 30)')
sed "s/@CLOSE_UTC@/$(date -u -d @$end '+%F %T')/" meow-geo-close.timer.in > /etc/systemd/system/meow-geo-close.timer
systemctl daemon-reload
systemctl enable --now meow-geo-close.timer meow-geo-shadow.service
systemctl list-timers meow-geo-close.timer
```

6. Linux 见证端凭据放在 `/etc/meow-geo-witness/probe.json`，启用 `systemctl enable --now meow-geo-probe.timer`。Mac 使用独立 LaunchAgent `io.github.meow-rs.geo-shadow`，在 `~/Library/Application Support/MewEdge/GeoShadow/` 安装 probe.py 和 pilot.json，以 Python 3 的绝对路径带参数 `-IB /绝对路径/probe.py /绝对路径/pilot.json --watch` 运行，RunAtLoad 开启，KeepAlive 仅在非正常退出时重启。读取原客户端本地身份、网关和新鲜运行状态，不改启动项或业务配置。开始后及时核对首条事件，窗口起始缺样也计入报告。

## 证据与检查

- P0 约每 15 秒只读获取设备归属、条款、凭据状态、远程暂停、网关报告、v1 实际授权和账本。若读取期间状态变化或 WAL 帧校验失败，放弃该轮。root 私有的 `/var/lib/meow-geo-baseline/` 中 p0.json 冻结，latest.json 刷新，audit-YYYYMMDD.json 按 trace 摘要保存审计，aliases.json 单独保存映射。源 IP 只进入受限的 `/run/meow-geo-input/context.json` 及核验内存。审计环采样无法保证捕获两轮间所有事件。
- 终端约每 30 秒向固定 cp 站点申请挑战。版本、地址族、网关、身份与暂停状态受校验。已认证来源变化即使在冷却期也撤回证据。两张随机票据分别只交给 cp 和 www，60 秒内用一次。两个来源都必须匹配当前出口。禁止客户端提供位置或目标。每 300 秒可重新签发，证明 900 秒到期。临时输入超过 45 秒、终端失联超过 90 秒、暂停或绑定变更时停止候选。影子判定无法代替业务停流。
- 位置按目录最长前缀匹配，国家表取自 Ubuntu iso-codes 的 ISO 3166-1 alpha-2 列。上线前逐条核对来源、覆盖增减和有效期，递增 dataset_version，同目录写临时文件后原子改名。进程校验失败时保留有效旧表并记录 directory_error。已匹配的前缀、国家、类型或 ASN 改变会使旧证据失效。目录仅覆盖本次验证的两个窄网段，过期后需重新核实，不能沿用标签或放宽前缀。
- 变更时及至少每 30 秒写一次 `/var/lib/meow-geo/events.jsonl` 和 latest.json。用以下命令检查。replay 只统计当前快照能满足的合成请求，不产生业务流量。

```bash
systemctl is-active meow-geo-shadow meow-geo-{baseline,probe,close}.timer
runuser -u meow-geo -- python3 -EsB /opt/meow-geo/report.py
runuser -u meow-geo -- python3 -IB /opt/meow-geo/replay.py
```

## 到期和回退

窗口到期，观察进程删除内存证明、清空最新候选并拒绝新请求。Mac 探测循环退出。到期后 30 秒，持久定时器停用两项采样定时器，移除运行时输入，以非特权账户生成 `/var/lib/meow-geo/final.json`。检查 `journalctl -u meow-geo-close` 及文件时间。出现输入异常、目录错误、采样间隔超过 45 秒、v1 或 WAL 差异、异常候选、违规调度或结算时 HOLD。期末少于两台各至少两次证明也 HOLD。REVIEW 仅表示可人工检查，仍须看各设备在线覆盖、冲突和审计明细。不会自动启动 P2。

提前撤销或期末下线时，先停 Mac LaunchAgent 和两项采样定时器，停止正在运行的采样服务。对比最新站点配置，仅撤下本次两个 include 和专用限频声明，校验 Nginx 后重载。再停用 close.timer 与 shadow.service，移除临时输入、试点密钥及启动项。保留受限基线与脱敏审计供本次复核，复核后按批次清退别名映射和试验文件。禁止回滚生产数据、账本或其他站点配置。
