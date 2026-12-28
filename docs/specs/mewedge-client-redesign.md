# MewEdge 客户端重设计规格（低门槛版）

高保真稿：[../design/mewedge-client-redesign.html](../design/mewedge-client-redesign.html)
实现：`crates/meow-edge-gui/src/{views,design,brand,icons}.rs`
依据：Ardot UI 设计规范（`guidelines-web-app.md` + `style-guide.md`）：一屏一件事、渐进披露、单一强调色、状态可见、约束优于装饰。

## 1. 问题诊断

原客户端的认知负担集中在三处：

- 入网说明 5 段长文，首屏一次要求读完共享内容、边界、双重身份、积分口径、控制权。
- 主界面用「可用积分 / 明日可用 / 今日贡献」三张等权卡片 + 长说明行，没有唯一焦点。
- 消费模式的系统代理确认段落超过 100 字，页脚隐私说明过长。

## 2. 四屏结构与主操作

| 屏 | 唯一问题 | 主操作 | 次级信息 |
|---|---|---|---|
| 1 入网 | 我怎么开始？ | 粘贴邀请码 → 继续 | 品牌节点 tile +「无需注册，一分钟完成」+ 页脚隐私短语 |
| 2 同意 | 我要同意什么？ | 同意并开始 | 3 条图标化要点 + 一行积分边界 + 条款版本行 |
| 3 贡献 | 我赚了多少 / 怎么停？ | 贡献开关 | 突出「可用积分」主卡 + 两张紧凑次要卡 + 一行构成说明 |
| 4 使用 | 我怎么连 / 怎么让浏览器用？ | 连接 / 断开 | 系统代理开关 + 直连名单（收起） |

## 3. 文案精简对照（已落地）

| 原文案 | 现文案 |
|---|---|
| 把闲置网络变成有用的连接 / 三步完成：填入邀请码 → 看一页说明 → 点一次同意… | 粘贴邀请码，开始使用 / 无需注册，一分钟完成 |
| 邀请码或完整邀请链接都可以；粘贴完整链接会自动识别平台地址。 | 粘贴完整链接会自动识别服务平台 |
| 下一步：阅读并同意 | 继续 |
| 开始之前，用一分钟了解 + 5 段条款 | 三条说明，一分钟读完 / 看清共享边界，再决定是否继续 |
| 共享内容 / 边界 / 控制权（3 段长文） | 共享什么 / 不会做什么 / 怎么退出（3 条图标化卡片） |
| 双重身份、积分口径（2 段长文） | 自己的设备不产生积分；积分仅限平台内使用，不可转让或兑换现金。 |
| 系统代理确认 100+ 字 | 开启后自动接管本机代理，可一键还原；本机与内网地址直通，不读取浏览记录，不安装虚拟网卡。 |
| 系统代理已开启 60+ 字 | 已开启，本机与内网地址直通，随时可一键还原。 |
| 不扫描局域网，不读取本机浏览记录；积分仅限平台内使用，不可转让或兑换现金。 | 仅共享闲置带宽 · 不读取本机内容 · 随时可停 |

## 4. 视觉令牌（与 `design.rs::refined_theme` 一致）

- 单一强调色：Hue 150。浅色 `#0f8a57` / 深色 `#2fb87b`；`brand::tile` 是界面唯一一处小面积渐变。
- 表面阶梯：浅色 page `#f4f6f5`、surface `#ffffff`；深色 page `#0e100f`、surface `#161917`、raised `#1d211e`；不使用纯黑。
- 边线：1px alpha hairline（浅 `rgba(20,42,30,.075)`、深 `rgba(255,255,255,.08)`），避免硬灰描边。
- 材质：`glass_chrome`（`Material::popover` + `backdrop_blur(18px)` + `Sheen::glass` + `AdaptiveTint::glass`）；卡片双层主题阴影 + 深色顶部高光；主指标卡 `accent_panel` 带极轻强调色溢光。
- 字体：系统无衬线；数字与地址 `tabular()`；主指标 39px（`TextSize::Xl3`）。
- 密度：主界面主卡占据剩余宽度、次卡固定 140px（约 1.7:1 权重），避免三等分卡片；100px 内完成主要信息获取。
- 动效：切屏 4px 淡入上升（`PAGE_ENTER_RISE`），遵守 reduced motion。
- 滚动条：滚动容器横跨整个窗口框架（`content-scroll`），正文仍以 `PAGE_MAX_W` 居中，因此 fenestra 内置的 6px 圆角滚动条贴窗口右缘、与阅读列留出 `PAGE_GUTTER` 呼吸空间，并由上下玻璃栏自然裁切在两栏之间；滚动条颜色继承 `theme.text_subtle × 0.6`（灰绿、随深浅色自适应），滚动时出现、静止后淡出。fenestra 暂不提供逐容器滚动条宽度/颜色定制，若要常驻细轨或品牌色需扩展框架渲染层。

## 4.1 无边框窗口壳（已落地）

参考 `wechat-ui/native` 的无边框实现，原生端以 `WindowOptions::borderless()` 去掉系统标题栏与外框，由客户端自绘 46px 玻璃标题栏（`design::TOP_BAR_H`）：

- 整条标题栏是 `.drag_region()`，空白处、品牌 lockup 与状态胶囊均可拖动窗口；窗口主体与其他控件不抢占拖拽。
- 左侧为 macOS 原生规格三色灯：12px 不透明矢量圆、8px 间距、1px 平台描边（`#ff5f57`/`#e0443e`、`#febc2e`/`#dea123`、`#28c840`/`#1aab29`），悬停显示 1.25px 像素对齐矢量 `× / − / □`（不用缩小的 24px Lucide 描边图标，避免发虚），通过 `WindowControl::{Close, Minimize, Maximize}` 触发真实的关闭、最小化、缩放；与标题栏其他区域一样遵守无障碍语义（按钮名「关闭窗口 / 最小化窗口 / 最大化窗口」）。
- 左侧紧跟品牌 lockup，中间是实时状态胶囊（圆点 + 「正在贡献 / 正在连接 / 已暂停 / 已停止 / 准备加入 / 阅读约定」），右侧保留深浅色切换与固定宽度（88px）的语义化同步槽位（「同步中… / 已同步 / 同步延迟」）；玻璃标题栏叠在环境光之上，与内容成为一体，而非独立的系统外框。
- 同步槽位不显示逐秒倒计时：1s 时钟仍累计 `update_age_secs` 供轮询与陈旧判定，但文案只在状态跃迁（正常 → 超过 30 秒未刷新 → 恢复）时变化，槽位宽度恒定，因此不会造成标题栏文字抖动或中间胶囊位移。
- 无头回归：`tests/shell.rs` 覆盖 `window_options().borderless`、标题栏拖拽区、三色灯 `window_control_at` 命中、最小尺寸 `680×480` 下的三段不重叠。

## 5. SVG 图标体系

客户端使用 fenestra vendored Lucide 子集（24×24、圆头描边、跟随主题色），高保真稿另绘制了同规格的语义图标用于设计评审：

- 已落地：`share-2`（品牌节点 / 可用积分）、`lock`（不会做什么 / 页脚隐私）、`log-out`（怎么退出）、`link`（邀请码 / 连接模式）、`check`（同意并开启）、`arrow-right`（继续）、`copy`、`file`、`x`、`pencil`、`chevron-up`。
- 设计稿扩展语义：`nodes`、`shield`、`bolt`、`power`、`share`、`arrow`、`chevron`、`list`、`clock`、`sliders`、`file`；统一 `stroke="currentColor"`、`stroke-width=1.7`，图标只做状态识别与视觉锚点，不替代文字。

- **已落地原生端**：星座节点插画（`kurbo::BezPath` + `path()`，两层描边/填充主题色）、环境光背景（两层 `radial_gradient()`）与 7 日贡献趋势曲线（Catmull-Rom 平滑曲线 + 淡色面积 + 末端圆点），见 `atmosphere.rs`；均为矢量/渐变绘制，无位图、无额外渲染循环，跟随浅/深色主题。
- **7 日趋势线数据源**：复用现有 `GET /api/v1/account/statements?days=7` 的 `periods[].contributed`（UTC 日结算，需 `statements:read`），由 `dev-` 换发短时 `acc-` 会话拉取并缓存；主屏每 30 秒节流刷新，缺失日填 0、未拉到数据只显示空态骨架，不展示静态假曲线。`UsageView.daily` 是消费侧按日明细，未挪用。

## 6. 状态与反馈

- 加载：与真实行高一致的骨架占位（`METRIC_LINE_H`），不用转圈。
- 空态：一句话说明缺少什么 + 下一步动作。
- 错误：就近内联提示，不弹全屏错误。
- 成功：状态胶囊变更 + 主开关/按钮文字即时更新。

## 7. Ardot 设计稿

- 画布文件：`MewEdge Client Redesign`（https://ardot.tencent.com/file/762793053243149），含 4 个可编辑屏：`01 入网 Join`、`02 同意 Consent`、`03 贡献 Home`、`04 使用 Consumer`。
- 高保真交互预览：`docs/design/mewedge-client-redesign.html`（四屏切换、深浅色切换、SVG 图标集与视觉令牌）。
- 画布由 HTML 导入生成，文字节点已完成字体校正；以原生客户端无头渲染快照与真实安装包为最终视觉口径。

## 8. 落地清单

- `brand.rs`：`NAME = "MewEdge"`，`TAGLINE = "闲置网络贡献"`，`tile()` 渐变节点图标 + `app_icon()` 4×4 超采样原生图标；`macos_app_icon()` / `export_iconset()` 导出满幅 1024px macOS 应用图标，`package-gui.sh` 经 `iconutil` 生成 `AppIcon.icns` 并写入 `CFBundleIconFile`，Finder / Dock / 启动台均显示品牌图标。
- `atmosphere.rs`：`ambient_backdrop()` 双点环境光 + `hero_art()` 星座插画卡片（620×132 设计网格，5 个节点与 2 个轨道环，主题色透明度分层）。
- `design.rs`：`refined_theme` / `glass_chrome` / `card_style` / `accent_panel` / `icon_action` 统一视觉语言。
- `icons.rs`：Lucide 语义图标薄封装，缺失图标在测试中直接 panic。
- `views.rs`：无边框自绘标题栏（交通灯 + 拖动区 + 实时状态胶囊）；入网品牌 tile + 精简文案；同意页 3 条图标化卡片；主界面标题随状态变化 + 主卡突出；消费页精简副标题与系统代理说明。
- `lib.rs`：`window_options()` 启用 `.borderless()` 并暴露给回归测试。
- `tests/shell.rs`：44 项 shell 测试全通过（含环境光、星座节点、7 日趋势线与无边框标题栏/交通灯断言），并生成 30+ 深浅色渲染快照用于视觉复核。
