# C0 本人设备协同 · iroh 文件传输与任务执行

2026-12-31 · P3 隔离验证 · [实施计划](../specs/edge-device-expansion-plan.md) · [Rust 客户端](../../crates/meow-collab/src/lib.rs)

> 最新进展见 [Mac 与 Android 协同面板及红米实测](iroh-device-panel.md)。本页记录首版命令行基线。

## 适用范围

先用同一台机器的两个终端复验，确认设备公钥、授权和收到的文件。原生客户端统一用 `meow_collab::Client` 的 `send`、`submit`、`status`、`cancel`、`fetch`。命令行使用同一套接口。`meow/collab/1` 使用独立的 iroh 端点和密钥，禁用中继，不读取网关授权、地区、积分或账户令牌。旧版[浏览器体验试验](private-compute.md)独立保留，默认关闭。

只对本人可信的设备开放。双方通过可信渠道核对完整公钥，地址只用于连接。当前为单个公钥的进程级授权，未验证平台同账户，接收方启动服务即允许此设备在会话期间使用所选能力。退出接收端即可结束授权。不要复用现网密钥或把密钥放进收件目录。不要发送带个人信息的原图做验收。

## 用两个终端复验

两个终端均从 P3 根目录运行。首次在发送端 A 构建并生成独立密钥。以下示例按 Cargo 默认产物目录编写，自定义 `CARGO_TARGET_DIR` 时改用对应路径。

```sh
cargo build --locked -p meow-collab
A=$(mktemp -d)
target/debug/meow-collab --key "$A/sender.key" id
```

接收端 B 把下方占位符替换成 A 打印的完整 `id`。可只保留 `--inbox` 或 `--thumbnails` 其中一项。两项都省略会拒绝启动。

```sh
B=$(mktemp -d)
SENDER='填入发送端公钥'
target/debug/meow-collab --key "$B/receiver.key" serve --allow "$SENDER" \
  --bind 127.0.0.1:0 --inbox "$B/inbox" --thumbnails
```

A 核对 B 输出的 `id` 和 `addr`。输入文件使用自行准备的测试 JPEG 或 PNG。`send` 用于保存完整文件，`submit` 独立携带任务输入，不需要先发文件。

```sh
RECEIVER='填入接收端公钥'
ADDR='填入接收端输出的地址和端口'
meow_collab_request() {
  target/debug/meow-collab --key "$A/sender.key" --peer "$RECEIVER" --addr "$ADDR" "$@"
}
meow_collab_request send ./sample.png
meow_collab_request submit ./sample.png
TASK='填入 submit 回执的 id'
meow_collab_request status "$TASK"
# completed 后取回
meow_collab_request fetch "$TASK" --output "$A/thumbnail.jpg"
```

文件回执含 `id`、长度与 SHA-256。B 在指定目录按 `<id>.bin` 查看，保留收到的文件时自行命名。双方均校验长度和摘要，写入目标已存在会失败。任务返回 JPEG，最长边 320 像素，保持比例，小图不放大，透明区填白。不会把任务原图存进收件目录。

要取消，重新提交一张较大的测试图，立即执行 `meow_collab_request cancel "$TASK"`，使用新任务的 ID。`queued` 或 `running` 可进入 `cancelling`，接收端停止子进程并结束任务后返回 `cancelled`，随后 `fetch` 失败。已经完成的任务保持 `completed`，重复取消返回实际状态。`failed` 也无法取回。批次结束在 B 按 Ctrl-C，已保存的文件和密钥需由本人管理。

## 边界与复验结果

- 双端默认仅绑定回环。如需独立设备测试，双方均显式指定各自私网 IPv4 的 `--bind`，发送端将该选项放在子命令前，`--addr` 使用 B 的私网地址和实际 UDP 端口。未提供公网发现、穿透保证或中继回退。
- 普通文件最多 32 MiB，接收进程预算 256 MiB，每次写入至少扣 1 MiB。当前整文件传送，没有断点续传和自动重试。回执丢失时先核对接收端，重复提交会新建记录。
- 只执行内置缩略图任务，单张最多 4 MiB、1600 万像素、单边 16384 像素。独立子进程执行上限 20 秒，不接受远程命令、URL、程序或路径。子进程使用接收方系统账户，未做操作系统沙箱隔离。
- 同时最多 4 个未结束任务，串行执行。共保留最多 64 条记录，单个结果最多 512 KiB。结束后约 10 分钟清除，进程退出即丢失任务和结果。允许重复取回到不同的新文件。
- 本轮仅在一台 Mac 上使用临时目录、不同密钥和独立进程进行真实 iroh 回环通信。验证了文件逐字节一致、陌生公钥拒绝、两项权限分离、PNG 和 JPEG 输入、640×360 转 320×180、禁止覆盖、损坏输入失败，以及 4000×4000 输入运行中取消和取消后拒绝取回。单元测试覆盖摘要与协议限制、队列满时取消及过期清理。另用命令行实传 33,554,432 字节，原文件、接收文件与回执摘要一致。再增加 1 字节后发送端拒绝，收件目录无新增文件，接收进程响应 Ctrl-C 正常退出。
- 后续已完成 Mac 与红米局域网传输和界面集成。断网重连和账户归属校验待验收。本轮不部署到 P1 或 M4，不开启公共调度、网络贡献或积分结算。

```sh
cargo test --locked -p meow-collab
cargo clippy --locked --no-deps -p meow-collab --all-targets -- -D warnings
cargo fmt -p meow-collab -- --check
```
