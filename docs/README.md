# fnos-nas-mcp Wiki

欢迎来到 **fnos-nas-mcp** 官方配置与运维指南。本项目是为 **fnOS / Linux NAS** 打造的生产级 **Streamable HTTP MCP**（Model Context Protocol）服务端套件，专为 **Gemini Web**、**Antigravity** 等远程 AI 客户端设计，兼顾严格沙箱隔离、Token 极简消耗、大文件带外传输与受控 Git/GitHub 自动化。

---

## 架构总览

```mermaid
flowchart LR
    Client["AI 客户端\n(Gemini Web / Antigravity / Cursor)"] -->|HTTPS + OAuth 2.0| CF["Cloudflare Access\n(身份鉴权 + /transfer/* 签名放行)"]
    CF -->|Cloudflare Tunnel| Local["NAS 本机回环\n127.0.0.1:8765 & 8766"]
    Local --> Ops["fnos-ops-mcp (38 Tools)\nFastMCP Streamable HTTP"]
    Local --> PK["private-knowledge-mcp (13 Tools)\nFastMCP Streamable HTTP"]
    Ops -->|受限代理| Proxy["docker-socket-proxy\n(EXEC=0, SECRETS=0)"]
    Ops -->|读写挂载| WS["/workspace"]
    Ops -->|只读挂载| Logs["/host_logs (只读)"]
    PK -->|读写挂载| KB["/knowledge"]
```

---

## 核心组件

| 服务名 | 仓库目录 | 本地监听端口 | 工具数 | 核心能力 |
| :--- | :--- | :--- | :---: | :--- |
| **`fnos-t440p-ops`** | `fnos-ops-mcp/` | `127.0.0.1:8765` | **38** | NAS 健康巡检与日志只读、受限 Docker 沙箱管理、AST 大纲、并行检索、自动检查点与验证失败回滚、受控 Git/GitHub 生命周期、大文件断点传输、视频/图片视觉检查 |
| **`PrivateKnowledge`** | `private-knowledge-mcp/` | `127.0.0.1:8766` | **13** | 面向大模型的私域 RAG 文档服务（Markdown/Code + PDF/DOCX/XLSX LRU 缓存）、高噪目录动态折叠、并行批量检索、16KB 安全分片与 >100MB 签名直传 |

---

## 从零开始配置指南（按顺序阅读）

1. **[01. NAS 端环境准备与 Docker 部署](./01-NAS-Docker-Deployment.md)** — 目录规划、`.env` 环境变量、`docker-compose` 启动与冒烟测试验证。
2. **[02. Cloudflare Tunnel 与 Access OAuth 鉴权](./02-Cloudflare-Tunnel-and-Access-OAuth.md)** — 公网隧道配置、`/mcp` 鉴权策略、DCR Client ID 注册与 `/transfer/*` 签名直传放行。
3. **[03. AI 客户端接入指南](./03-Client-Integration.md)** — 在 Gemini Web（Custom MCP）与本地客户端中接入 `mcp` / `rag` 端点及省 Token 技巧。
4. **[04. 受控 GitHub 自动化与安全脱敏机制](./04-GitHub-Automation-and-Credentials.md)** — 安全配置 `.git-credentials`、检查点回滚、CAS 并发锁与密钥防泄漏机制。
5. **[05. 常见故障排查与日常维护](./05-Troubleshooting-and-Maintenance.md)** — 401/403/421 排查、流式缓冲问题、升级与回滚流程。
