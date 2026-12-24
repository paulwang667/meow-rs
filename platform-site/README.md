# 喵节点 平台官网（静态站点）

面向住宅贡献者的「喵节点」平台官方入口，独立于 meow-rs 内核文档站，不混用品牌。

- **定位**：闲置算力贡献平台 —— 现在从闲置网络贡献开始，未来接入 AI 算力贡献。
- **形态**：纯静态 HTML / CSS / JS，无构建链、无外部字体或 CDN 依赖；可直接部署到任意静态托管或由 controller 反向代理托管。
- **目录独立**：与 `website/`（VitePress，meow-rs 文档）完全分离，可独立发版与部署。

## 页面

| 文件 | 路由 | 作用 |
|---|---|---|
| `index.html` | `/` | 官网首页：定位、如何贡献、现状与 AI 算力路线图、安全边界、积分规则、FAQ |
| `download.html` | `/download.html` | 下载与安装：macOS / Windows / Linux 指引、三步入网、环境要求（当前内测，安装包按邀请发放） |
| `terms.html` | `/terms.html` | 条款与隐私：当前版本（`residential-edge-v1` / `residential-use-v1`）的通俗说明 |
| `join.html` | `/join/<invite>` 或 `/join.html?invite=<invite>` | 邀请落地页：校验邀请码格式、一键复制、入网步骤 |
| `styles.css` | — | 共享样式（浅色 / 深色，跟随客户端 hue-150 绿色品牌色） |
| `site.js` | — | 渐进增强：主题切换、邀请码提取与复制、滚动显现 |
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
root /var/www/miao-site;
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
    root * /var/www/miao-site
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
- 域名确定后，在各页 `<head>` 补 `canonical` 与 `og:url` / `og:image` 绝对地址（当前刻意未硬编码域名）。

## 现状与待补

- 安装包尚未公开发布：`download.html` 三个平台卡片均为「按邀请发放 / 准备中」，未放置任何虚构下载按钮。安装包与签名完成后，把卡片替换为真实下载链接并附校验和。
- 本页条款为当前版本（`residential-edge-v1` / `residential-use-v1`）的通俗说明；法律审阅（OBS-06）定稿后同步更新正文与日期。
- 用户门户（注册、钱包明细、邀请管理、申诉）与运营后台不在本静态站点范围内。
