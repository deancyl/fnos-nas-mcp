# 05. 常见故障排查与日常维护

---

## 1. 常见报错与解决速查

### Q1：Gemini Web 提示 OAuth 授权成功，但调用工具时返回 `401` / `403` 或超时
* **排查 Cloudflare Access**：确认你的 Access Policy 包含了当前登录 Gemini Web 时使用的 Google/GitHub 邮箱。
* **排查 Redirect URI**：检查 OAuth Client 配置中的 `redirect_uris` 是否与 Gemini Web 当前界面显示的 `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-*` 完全一致（一字不差）。
* **排查隧道状态**：在 NAS 上查看 `cloudflared` 日志，确认 `http://127.0.0.1:8765` 与 `8766` 连通无误。

### Q2：大文件直传链接（`/transfer/download` 或 `/transfer/upload`）`curl` 下载失败或返回 HTML 登录页
* **原因**：Cloudflare Access 拦截了 `/transfer/*` 路径，要求交互式登录。
* **解决**：参考 [02. Cloudflare Tunnel 与 OAuth](./02-Cloudflare-Tunnel-and-Access-OAuth.md#3-放行带外大文件直传路径transfer)，为 `mcp.example.com/transfer/*` 和 `rag.example.com/transfer/*` 配置独立的 `Bypass` 规则。

### Q3：`create_transfer_url` 生成的链接域名仍然是 `mcp.example.com` 或 `rag.example.com`
* **原因**：`.env` 中的 `PUBLIC_MCP_URL` / `PUBLIC_RAG_URL` 未正确传入容器。
* **解决**：检查根目录下 `.env` 文件，并使用 `docker compose --env-file ../.env up -d --force-recreate` 重建容器。

### Q4：返回 `421 Misdirected Request` 或 `Invalid Host header`
* **原因**：部分反代未透传原始 `Host` 头或客户端请求头中的 `Host` 与后端预期不匹配。
* **解决**：在 Nginx/Caddy 等反代中确保配置 `proxy_set_header Host $host;`（Cloudflare Tunnel 默认会自动处理）。

### Q5：为什么容器不能直接执行 `docker exec`？
* **设计如此**：`fnos-ops-mcp` 挂载的 `docker-socket-proxy` 默认配置了 `EXEC: 0`、`VOLUMES: 0`、`SECRETS: 0`，仅允许查看容器列表、日志与安全启停（`ALLOW_START/STOP/RESTARTS=1`），防止容器逃逸风险。如果确实在隔离测试场景需要放开，请谨慎评估风险后再调整 `docker-compose.yml`。

### Q6：`PrivateKnowledge` 列目录返回被截断或检索很慢
* **原因**：知识库中可能存在未清理的大型临时分片（如 `*.7z.~#0`）或包含数百个 CSV/图片的子目录。
* **解决**：
  * `kb_list` 默认 `depth=1` 且会自动折叠大叶子目录，优先使用 `dirs_only=True` 看目录骨架。
  * 对海量碎文件目录，可将其移出高频检索路径或直接在 `kb_search` 中指定精确 `subpath`。

---

## 2. 日常升级与维护

### 更新到最新版本

```bash
cd fnos-nas-mcp
git pull origin main

# 重建并平滑重启两个服务
cd fnos-ops-mcp && docker compose --env-file ../.env up -d --build
cd ../private-knowledge-mcp && docker compose --env-file ../.env up -d --build
```

### 升级后必跑健康检查

```bash
# 检查容器状态与最近日志
docker logs --tail 50 fnos_ops_mcp
docker logs --tail 50 private_knowledge_mcp

# 运行冒烟测试
docker cp fnos-ops-mcp/tests/test_mcp_smoke.py fnos_ops_mcp:/tmp/test_mcp_smoke.py
docker exec -e PYTHONPATH=/app fnos_ops_mcp python3 /tmp/test_mcp_smoke.py

docker cp private-knowledge-mcp/tests/test_mcp_smoke.py private_knowledge_mcp:/tmp/test_mcp_smoke.py
docker exec -e PYTHONPATH=/app private_knowledge_mcp python3 /tmp/test_mcp_smoke.py
```

### 查看审计日志

* `fnos-ops-mcp` 审计日志位于：`HOST_WORKSPACE_DIR/mcp_audit.log`
* `private-knowledge-mcp` 审计日志位于：`PK_DATA_DIR/kb_audit.log`
