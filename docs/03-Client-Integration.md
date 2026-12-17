# 03. AI 客户端接入指南

完成 NAS 部署与域名穿透后，即可在各 AI 客户端中挂载使用。两个服务均采用最新 **Streamable HTTP** 单端点协议（默认挂载路径为 `/mcp`）。

---

## 1. Gemini Web（网页端）接入

1. 打开 Gemini Web → **MCP / Extensions 设置** → 添加自定义 MCP（Custom MCP）。
2. 分别填写两个服务的端点信息：

| 项目 | `fnos-t440p-ops` (NAS 运维与代码) | `PrivateKnowledge` (私域知识库) |
| :--- | :--- | :--- |
| **MCP Name** | `Fnos Ops`（自定义） | `PrivateKnowledge`（自定义） |
| **Server URL** | `https://mcp.example.com/mcp` | `https://rag.example.com/mcp` |
| **Transport** | `Streamable HTTP` | `Streamable HTTP` |
| **Auth** | OAuth 2.0（填入步骤 02 获取的 `Client ID`） | OAuth 2.0（填入步骤 02 获取的 `Client ID`） |

3. 保存并点击 **Connect / 授权**，按提示完成 Google/Cloudflare Access 登录确认即可。

---

## 2. 本地或桌面端 MCP 客户端接入（Antigravity / Cursor / Claude Desktop）

如果你在局域网内直接使用（无需走公网隧道），可以直接指向 NAS 的局域网地址或 SSH 端口转发后的 `127.0.0.1`：

```json
{
  "mcpServers": {
    "fnos-ops-mcp": {
      "url": "http://127.0.0.1:8765/mcp"
    },
    "private-knowledge-mcp": {
      "url": "http://127.0.0.1:8766/mcp"
    }
  }
}
```

> [!NOTE]
> 如果你从外网通过 HTTPS 接入本地客户端，请将 `url` 替换为 `https://mcp.example.com/mcp` 并配置对应的 Bearer Token / OAuth Header。

---

## 3. 高效调用与省 Token 最佳实践

本套件专门针对大模型上下文窗口和公网 RTT 延迟进行了深度优化，推荐在客户端提示词或项目规则（`GEMINI.md`）中引导模型使用以下策略：

### 针对 `fnos-ops-mcp`
* **单次 RTT 冷启动**：首次进入某个项目目录时，直接调用 `workspace_list(path="...", context_snapshot=True)`，一次往返即可获取项目规则摘要（`GEMINI.md` / `AGENTS.md`）、`git status/log` 与目录树（上限 5,000 字符）。
* **并行搜索与 AST 大纲**：用 `workspace_search(queries=[...])` 一次性并发执行最多 6 条检索；超过 300 行的代码先调用 `workspace_outline` 查行号，再精准读取区间。
* **安全多文件编辑与回滚**：修改多处代码优先用 `workspace_multi_edit(..., verify_cmd="...", rollback_on_verify_fail=True)`；一旦校验失败，服务端自动从 `.mcp_checkpoints/` 回滚。
* **Blender 3D 建模与视觉闭环**：用 `blender_run` 执行 `bpy` 脚本生成/修改 `.blend`，再用 `blender_preview(views="quad", engine="WORKBENCH")` 秒级生成四视图拼图内联自检（或 `CYCLES` + `turntable` 转台视频），最后用 `blender_export` 一键导出 `GLB`/`FBX`/`OBJ`/`STL`。

### 针对 `PrivateKnowledge`
* **禁止根目录深层盲扫**：`kb_list(depth=1)` 会自动折叠超大叶子目录（如包含 50+ 文件的导出数据目录），避免上下文瞬间爆炸。
* **大文档分段精读**：超过 10KB 的 Markdown/PDF/DOCX 先用 `kb_outline` 看结构，再用 `kb_read` 按行号/页码精读，或用 `kb_read_batch` 一次批量读取多个小文件。
* **大文件 0-Token 直传**：超过 16KB–512KB 的二进制/视频/压缩包，调用 `kb_create_transfer_url` 生成带签名 URL 进行带外传输。

---

下一步：**[04. 受控 GitHub 自动化与安全脱敏机制](./04-GitHub-Automation-and-Credentials.md)**
