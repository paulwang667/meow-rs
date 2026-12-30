# MewEdge 平台官网（静态站点）

面向住宅贡献者的 MewEdge 平台官方入口，独立于 meow-rs 内核文档站，不混用品牌。

- **定位**：闲置算力贡献平台 —— 现在从闲置网络贡献开始，未来接入 AI 算力贡献。
- **形态**：纯静态 HTML / CSS / JS，无构建链、无外部字体或 CDN 依赖；可直接部署到任意静态托管或由 controller 反向代理托管。
- **目录独立**：与 `website/`（VitePress，meow-rs 文档）完全分离，可独立发版与部署。

## 页面

| 文件 | 路由 | 作用 |
|---|---|---|
| `index.html` | `/` | 官网首页：定位、如何贡献、现状与 AI 算力路线图、安全边界、积分规则、FAQ |
| `download.html` | `/download.html` | 下载与安装：macOS / Windows / Linux 指引、三步入网、环境要求（当前内测，安装包按邀请发放） |
| `terms.html` | `/terms.html` | 条款与隐私：当前版本（`residential-edge-v1` / `residential-use-v1`）的通俗说明 |
| `join.html` | `/join/<invite>` 或 `/join.html?invite=<invite>` | 邀请落地页：校验邀请码格式、一键复制、入网步骤、微信浏览器引导与完整 og / Twitter 分享卡片 |
| `styles.css` | — | 共享样式（浅色 / 深色，跟随客户端 hue-150 绿色品牌色） |
| `site.js` | — | 渐进增强：主题切换、邀请码提取与复制、微信浏览器引导、滚动显现、网络现状快照渲染 |
| `network-snapshot.json` | `/network-snapshot.json` | 脱敏区域级汇总快照（阶段 0），由 control plane 定时生成并同步到静态目录 |
| `og-invite.png` | `/og-invite.png` | 自托管邀请分享卡片图（1200×630，含品牌、标题、三步入网与合规提示；不含真实邀请码，避免 Referer 泄露） |
| `og-invite.svg` | — | 分享卡片矢量源文件，改稿后用 `rsvg-convert -w 1200 -h 630 og-invite.svg -o og-invite.png` 重新生成 |
| `favicon.svg` | — | 品牌标（连接节点圆角渐变块） |

## 本地预览

```bash
cd platform-site
python3 -m http.server 8080
# 打开 http://127.0.0.1:8080/
```

验证邀请落地页时，用查询串形式即可（无需服务器改写）：

```
http://127.0.0.1:8080/join.html?invite=inv-0123456789abcdef0123456789abcdef0123
```

生产环境的邀请链接是路径形式 `https://<平台域名>/join/inv-<36 hex>`，需要静态托管侧做一条改写，让 `/join/*` 落到 `join.html`。页面脚本会从 `location.pathname` 读取邀请码，并用 `<base>` 把相对资源与站内链接锚回站点根（同时兼容根域名部署与子路径部署），所以样式、脚本与返回首页等链接在 `/join/<code>` 下仍可正常加载。

## 部署

任一静态托管都可直接托管本目录；若使用平台主域名，建议同域反代：

- `/` → 本静态站点
- `/join/*` → 改写至 `join.html`（保持地址栏不变）
- `/api/*` → controller

Nginx 示例：

```nginx
root /var/www/meow-site;
location /join/ {
    try_files /join.html =404;
}
location / {
    try_files $uri $uri/ =404;
}
location /api/ {
    proxy_pass http://127.0.0.1:9091;
}
```

Caddy 示例：

```caddy
example.com {
    root * /var/www/meow-site
    @join path /join/*
    rewrite @join /join.html
    reverse_proxy /api/* 127.0.0.1:9091
    file_server
}
```

GitHub Pages 不支持路径改写，若临时托管在 Pages 上，邀请链接请用 `join.html?invite=<code>` 形式，或加 `404.html` 回退；正式域名上线后建议按上面的反代方式部署。

### 与 controller 的衔接

- 邀请 bootstrap 里的 `tos_url` 配成 `https://<平台域名>/terms.html`，客户端「打开平台条款网页」与明细页条款链接即可直达本页。
- controller 签发的邀请链接形如 `https://<平台域名>/join/inv-<36 hex>`；静态站点按上面的 `/join/*` 改写后即可落地到 `join.html`。
- 正式域名已确定为 `www.ai4opc.com.cn`，各页 `<head>` 已补 `canonical` 与 `og:url` 绝对地址（`og:image` 待正式分享图确定后再补）。
- 以 `deploy/controller/production.json.example` 为模板填写正式域名的 TLS 证书、`billing.consumption.portal_endpoint`（客户端连接入口）与 `billing.experience.self_invite_gateway_id`（64-hex 网关 edge id），并替换所有 `*.example` 与占位符；未替换的自助邀请网关 id 会在启动校验阶段被拒绝（fail-closed）。
- 正式发布包请使用 `scripts/release/sign-release.sh` 签名，并将 `download.html#verify` 中的公钥指纹与 `meow_common::release_manifest::PINNED_RELEASE_PUBLIC_KEY_HEX` 保持一致（详见 `docs/runbooks/release-signing.md`）。
- `terms.html` 第 10 节的运营主体、统一社会信用代码/备案、客服与投诉邮箱目前为占位，正式上线前必须替换并完成法务复核。

## 网络现状可视化（阶段 0）

首页 `#network` 区块用抽象星座图 + 区域级指标呈现真实网络现状，无地图依赖、无外部 SDK，无 JS 时显示诚实的静态基线（0 台 / 待接入）。

**快照契约**（`network-snapshot.json`）：

```json
{
  "updated_at": "2026-12-29T13:20:00+08:00",
  "online_edges": 0,
  "active_regions": 0,
  "relay_mode": "official-n0",
  "regions": [
    { "code": "APAC", "label": "亚太", "count": 0 },
    { "code": "EU", "label": "欧洲", "count": 0 },
    { "code": "NA", "label": "北美", "count": 0 }
  ]
}
```

- **来源与刷新**：control plane 在 `https://cp.ai4opc.com.cn/api/v1/network/snapshot` 提供公开只读脱敏接口（60 秒缓存），经内核端点的 `/api/iroh/edges` 聚合真实在线数后只输出白名单计数。`deploy/controller/refresh-network-snapshot.sh` 校验字段并原子替换本文件，`deploy/controller/meow-network-snapshot.timer` 每 5 分钟触发一次；官网只读取静态 JSON，不做实时长轮询。接口或内核不可用时返回 503，刷新脚本保留旧文件不写假数据。
- **脱敏规则**：只输出计数、区域、更新时间与中继模式；绝不输出 `endpoint_id`、`egress_ip`、精确经纬度或用户身份。区域归属必须来自客户端**明示自愿授权**（默认关闭），不得由服务端根据 IP 自动推断后公开；单区域少于 3 台时并入「其他」，避免反推个人住宅位置。
- **fail-closed**：`site.js` 对字段类型、范围、区域白名单与时间戳做严格校验；缺失、非法或请求失败时显示「统计暂不可用」，绝不回落到写死的假数字，也不点亮占位区域。
- **升级条件**：真实覆盖区域 ≥3 个后再评估阶段 1 地图可视化。届时应使用合规底图（腾讯地图，海外区域属非默认场景，需自行在 `lbs.qq.com` 申请 key 并通过后端代理转发鉴权，禁止 Google / Mapbox / OpenStreetMap 等未获资质底图），仍只做区域级聚合气泡，并核对国界及港澳台标注符合国家标准。

## 文案与合规口径

本站在 2026-12-24 做过一次文案法律风险审查，后续改稿请沿用以下口径：

- **不使用代理 / 翻墙语汇**：不出现「中转」「代理出口」「机场」「节点（指他人设备）」「出口 IP」等表述；统一用「闲置上行」「转发支持」「家庭网络出口」「公网出口地址」。
- **积分不金融化**：不写「提现」「交易」「变现」「收益」「闭环」「账户余额」；统一「仅限平台内使用」「不具有货币价值，不可转让、赠送、买卖或兑换现金及财物」，且不作为薪酬、劳务报酬、投资回报或收益承诺。
- **隐私承诺必须与实现一致**：客户端不读取本机浏览历史、不扫描局域网；网关审计会记录目标地址与端口（不含传输内容），公网出口地址按 /24、/64 脱敏——文案不得写成「不记录任何浏览信息」这类绝对表述。
- **邀请码不是一次性**：控制器支持 `expires` + `max_uses`（默认 1 小时、上限 100 次），统一写「限时有效、有使用次数上限、可撤销」。
- **未成年人、授权来源与运营商条款**：条款与下载页必须保留 18 周岁、本人合法设备/网络、确认宽带合同与当地规定允许的提示。
- **规划不构成承诺**：AI 算力贡献标注「规划中」，并写明「规划可能调整，不构成服务承诺」。
- **禁止用途与责任限制**：条款保留违法用途清单（规避网络管理措施、攻击、欺诈、色情、赌博、侵权等）、投诉举报渠道、服务按现状提供与责任限制。
- **主体信息待补**：运营主体、联系方式、投诉处理流程目前为占位说明；正式上线前必须替换为真实主体信息（ICP 备案 / 公安备案按所在地要求办理）。
- **改动边界**：官网改稿只能降低误导宣传与承诺风险，不能替代对业务模式本身的合规评估（住宅带宽共享是否构成需许可的电信业务、跨境联网合规、ISP 条款、税务与支付等），上线前建议由执业律师复核正式协议文本。
- **2026-12-29 降门槛口径**：主 CTA 为「下载客户端」，「已有邀请码」作次级入口；客户端已预置服务平台地址，官网不再要求手填；macOS 首次打开只教「右键 → 打开」，不提供终端命令；Ed25519 / SHA-256 签名校验折叠为「进阶」；Windows / Linux 未开放前不展示可操作的安装步骤。后续改稿请沿用，避免重新引入技术门槛。
- **2026-12-29 网络现状口径**：面向用户的称谓统一用「在线贡献设备」「覆盖区域」「接入方式」，不出现「全球节点」「全球加速」「低延迟保障」等未经证实的覆盖与 SLA 承诺；星图仅作抽象示意，不对应真实地理坐标；只展示区域级汇总与「待接入」状态，0 台时如实显示 0，不画占位点。
- **2026-12-29 邀请获取口径**：首页 `#invite` 区块与各页 FAQ/CTA 统一说明「邀请码由平台定向发放或已入网满 24 小时用户在客户端『邀请好友』生成」；不虚构公开领取入口、不公开自取有效邀请码；未指定对外申请渠道前不写具体联系方式。生产 nginx 已配置 `/join/*` → `join.html` 改写，邀请链接可直接落地。
- **2026-12-29 社交分享口径**：条款允许通过社交渠道分享邀请码，同时禁止批量生成/发放、公开挂网供陌生人自取、转售或商业推广；客户端提供邀请口令、二维码海报（本地离线生成）与分享链接三种载体，不接第三方分享 SDK。`/join/<inv-36hex>` 由 nginx `sub_filter` 注入动态 `og:url` / `og:description`（同步覆盖 `twitter:description`），`og:image` 使用自托管且不含真实邀请码的 1200×630 完整分享卡片 `og-invite.png`（矢量源 `og-invite.svg`）；微信内置浏览器显示「在浏览器打开」引导。二维码海报由 `crates/meow-edge-gui/assets/invite-poster-template.svg` 渲染为内嵌模板，客户端运行时本地离线叠加二维码与可读邀请码（600×880 PNG，含品牌、三步入网、有效期与合规提示）。积分用途明确为「抵扣平台内网络使用额度，按实际消耗扣减」，邀请积分奖励留待下一阶段。

### 客户端文案同步

- 客户端 GUI（`crates/meow-edge-gui/src/views.rs`）的页脚隐私行、入网页标题与说明、同意页 5 条要点、空钱包提示、积分总额与明细标签已按同一口径同步（2026-12-24），对应测试断言在 `crates/meow-edge-gui/tests/shell.rs` 同步更新。

## 现状与待补

- macOS arm64 内测包已公开可下载（`canary/MewEdge-0.30.0-macos-arm64-canary-d7a86d3f.dmg` + `.sha256`），仅 ad-hoc bundle 签名；Windows / Linux 尚未开放，卡片保持「准备中」，不放虚构下载按钮。正式签名发布时再把校验步骤切到 `release-manifest.json` / `release-manifest.sig`（`download.html#verify` 已就绪）。
- 本页条款为当前版本（`residential-edge-v1` / `residential-use-v1`）的通俗说明；法律审阅（OBS-06）定稿后同步更新正文与日期。
- 用户门户（注册、钱包明细、邀请管理、申诉）与运营后台不在本静态站点范围内。
