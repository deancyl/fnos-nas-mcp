# 02. Cloudflare Tunnel 与 Access OAuth 鉴权

由于 `fnos-ops-mcp` 和 `private-knowledge-mcp` 默认仅绑定在 `127.0.0.1`，且 **Gemini Web** 等云端大模型无法直接连接局域网 IP，最安全且零公网端口暴露的方案是：**Cloudflare Tunnel（内网穿透） + Cloudflare Access（OAuth 身份鉴权）**。

---

## 1. 配置 Cloudflare Tunnel（Public Hostname）

在你的 NAS（或同一局域网主机）上运行 `cloudflared` 后，进入 **Cloudflare Zero Trust → Networks → Tunnels → 你的 Tunnel → Public Hostname**，添加两条路由：

| 子域名 | Service Type | URL | 对应服务 |
| :--- | :--- | :--- | :--- |
| `mcp.example.com` | `HTTP` | `127.0.0.1:8765` | `fnos-ops-mcp` |
| `rag.example.com` | `HTTP` | `127.0.0.1:8766` | `private-knowledge-mcp` |

> [!IMPORTANT]
> **如果你前方还经过了 Nginx / Caddy / Lucky 等本地反向代理**：
> 务必关闭响应缓冲（Nginx 中设置 `proxy_buffering off;`），并开启 HTTP/1.1 Keep-Alive 或 HTTP/2，防止 Streamable HTTP 的流式分块被缓冲导致首字节延迟（TTFB）升高或超时。

---

## 2. 配置 Cloudflare Access 保护 MCP 端点

切勿将管理 NAS 的 MCP 端点裸奔在公网上！我们需要为 `mcp.example.com` 和 `rag.example.com` 配置 Cloudflare Access 鉴权：

### 2.1 创建 Access Application（SaaS / Self-hosted）

进入 **Zero Trust → Access → Applications → Add an application**：

1. 为 `mcp.example.com` 和 `rag.example.com` 分别创建规则，或使用通配符策略保护整个子域。
2. **Policy（访问策略）**：
   * Action: `Allow`
   * Include: `Emails` 填写你自己的邮箱（如 Google Workspace / Gmail），确保**只有你本人**通过身份校验后才能访问。
3. **身份提供商（Identity Provider）**：
   * 在 **Zero Trust → Settings → Authentication** 中配置 Google 或 GitHub 登录。

---

## 3. 放行带外大文件直传路径（`/transfer/*`）

两个 MCP 服务都内置了 **0-Token 带外大文件直传机制**（`/transfer/download`、`/transfer/upload`、`/transfer/upload_chunk`、`/transfer/commit`）。

* 这些接口**不经过大模型上下文**，而是由客户端/本地脚本通过 `curl` 或浏览器直接请求，并由服务端的 `.transfer_secret` 使用 **HMAC-SHA256 + 过期时间戳** 进行签名校验。
* 如果 Cloudflare Access 拦截了 `/transfer/*`，`curl` 下载大文件时会收到 `302` 跳转到登录页而失败。

### 配置 Bypass 规则

在 **Zero Trust → Access → Applications** 中，为以下路径添加独立的 Application（优先级高于主路径）或 Bypass 策略：

* Path: `mcp.example.com/transfer/*` → Policy Action: `Bypass` (Include: `Everyone`)
* Path: `rag.example.com/transfer/*` → Policy Action: `Bypass` (Include: `Everyone`)

> [!NOTE]
> `/transfer/*` 开启 Bypass 是安全的：所有没有携带有效 `sig`、`exp`、`path` HMAC 签名的请求都会被 `server.py` 直接返回 `403 Forbidden`。

---

## 4. 为 Gemini Web 注册 OAuth Client ID（DCR 流程）

当你在 **Gemini Web** 中添加自定义 MCP 时，平台会要求配置 OAuth 2.0 鉴权并返回一个专属的回调地址（Redirect URI），格式通常为：

```text
https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<random_hex>
```

如果你的 Access / OAuth 网关支持 **动态客户端注册（Dynamic Client Registration, DCR）** 或手动新建 OAuth Client：

1. 在 Gemini Web 的添加 MCP 界面中，先复制系统分配给你的 `Redirect URI`。
2. 向你的 OAuth 授权服务器（或 Cloudflare Access OIDC / 自建 OAuth Proxy 的 `/register` 端点）提交 DCR 注册，或后台添加应用，将上述 `Redirect URI` 加入白名单。
   * DCR 请求示例：
     ```bash
     curl -X POST https://your-oauth-domain/register \
       -H "Content-Type: application/json" \
       -d '{
         "client_name": "Gemini Web Custom MCP",
         "redirect_uris": [
           "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-xxxxxxxx"
         ],
         "grant_types": ["authorization_code", "refresh_token"],
         "response_types": ["code"],
         "token_endpoint_auth_method": "none"
       }'
     ```
3. 获取返回的 `client_id`（以及可选的 `client_secret`），填回 Gemini Web 的 MCP 配置表单中完成 OAuth 授权绑定。

> [!TIP]
> 每次在 Gemini Web 新建一个不同的 Custom MCP 连接（例如分别接入 `fnos-ops-mcp` 和 `private-knowledge-mcp`），Gemini Web 可能会生成两个不同的 `user_bound_custom-mcp-*` Redirect URI，请分别为它们注册对应的 `client_id`。

---

下一步：**[03. AI 客户端接入指南](./03-Client-Integration.md)**
