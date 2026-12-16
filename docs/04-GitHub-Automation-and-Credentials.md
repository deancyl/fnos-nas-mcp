# 04. 受控 GitHub 自动化与安全脱敏机制

为了解决远程 AI 客户端无法直接向 GitHub 推送代码或创建新仓库的痛点，`fnos-ops-mcp` 内置了受控的 Git 与 GitHub 生命周期工具，同时在底层实现了多重防泄漏隔离。

---

## 1. 配置 Git 与 GitHub 凭证

`fnos-ops-mcp` 支持从容器内工作区根目录（`/workspace/.git-credentials`）或 Git 标准凭证存储中读取 GitHub Personal Access Token（PAT），但**绝对禁止大模型通过任何读取工具看到明文 Token**。

### 初始化凭证文件

在 NAS 宿主机对应 `HOST_WORKSPACE_DIR` 目录下创建 `.git-credentials`（权限设为 `600`）：

```bash
cat <<'EOF' > /opt/fnos-nas-mcp/workspace/.git-credentials
https://<你的GitHub用户名>:<你的GitHub_PAT>@github.com
EOF
chmod 600 /opt/fnos-nas-mcp/workspace/.git-credentials
```

建议为 PAT 勾选最小必要权限（Fine-grained PAT 或 Classic `repo` scope）。

---

## 2. 可用的受控 Git/GitHub 工具

大模型在日常开发中无需手动拼接危险的 shell 命令，可直接调用以下受控工具：

| 工具名 | 核心用途 | 安全边界 |
| :--- | :--- | :--- |
| `workspace_git` | 支持 `status`, `diff`, `log`, `show`, `blame`, `branch`, `tag`, `add`, `commit`, `push`, `restore` | 中文多行 commit message 强制走 `git commit -F -` stdin；`restore` 前自动落盘检查点；输出自动剥离 URL 中的 Token |
| `github_repo_create` | 通过 GitHub REST API 新建公开/私有仓库并配置 Description / Topics | 仅限绑定到凭证所属的 Owner；严禁返回或打印凭证 |
| `github_repo_publish` | 一键关联 `origin` 并推送分支与 Tag | 自动清理远程 URL 中的凭据信息 |
| `github_release_create` | 创建 GitHub Release 并附带 Release Notes | 仅操作显式指定的仓库与 Tag |

---

## 3. 内置安全防线（Zero-Leakage Design）

1. **敏感路径绝对拦截（Read/Write/Search Jail）**
   * `server.py` 硬编码保护 `.git-credentials`、`colab-bridge/data/tokens`、`.mcp_tasks/.transfer_secret`、`.mcp_checkpoints` 等核心文件，任何读取、搜索、删除、列目录操作均无法触及这些路径。
   * `PROTECTED_ROOT_FILES` 禁止 AI 篡改容器自身的 `server.py`、`Dockerfile` 和 `docker-compose.yml`。

2. **全局输出脱敏与占位符写回拦截**
   * 所有 `workspace_read`、`workspace_search`、`workspace_git` 返回前都会经过 `_redact_secrets()` 扫描，自动将形如 `ghp_*`、`github_pat_*`、`sk-*`、`AIza*`、`AKIA*` 及 `Bearer ...` 的敏感串替换为 `[REDACTED:...]`。
   * 如果大模型试图把包含 `[REDACTED` 的文本写回文件，写入引擎会直接抛出 `REDACTED_PLACEHOLDER_WRITEBACK` 拦截错误，防止破坏真实配置。

3. **CAS 乐观并发锁（`expected_sha256`）与自动检查点**
   * `workspace_read` 会返回文件当前摘要 `| sha256:<16hex>`。
   * 写入或编辑时传入 `expected_sha256`，若磁盘文件在此期间被其他进程修改，操作将被安全拒绝，避免静默覆盖。
   * 每次修改/删除都会在 `.mcp_checkpoints/` 生成滚动保留（最多 50 份）的快照，可通过 `workspace_fs(action="checkpoints")` 与 `restore_checkpoint` 随时恢复。

---

下一步：**[05. 故障排查与日常维护](./05-Troubleshooting-and-Maintenance.md)**
