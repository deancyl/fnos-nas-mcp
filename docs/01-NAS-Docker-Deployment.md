# 01. NAS 端环境准备与 Docker 部署

本页介绍如何在 **fnOS（飞牛 OS）** 或任意 **Linux NAS** 上从零部署 `fnos-ops-mcp` 与 `private-knowledge-mcp`。

---

## 1. 前置环境要求

* **操作系统**：fnOS / Debian / Ubuntu 等支持 Docker 的 Linux 主机
* **容器运行时**：Docker Engine + Docker Compose v2（`docker compose version`）
* **测试环境（可选）**：宿主机或容器内 Python 3.10+（用于运行 `test_mcp_smoke.py`）
* **安全前提**：两个服务默认仅监听 `127.0.0.1:8765` 与 `127.0.0.1:8766`，**请勿**直接将这两个端口以明文 HTTP 暴露到公网 `0.0.0.0`。

---

## 2. 规划目录并拉取代码

建议在 NAS 存储卷中划出独立的根目录（例如 `/opt/fnos-nas-mcp` 或你存储池下的 docker 目录）：

```bash
# 1. 克隆仓库
git clone https://github.com/deancyl/fnos-nas-mcp.git
cd fnos-nas-mcp

# 2. 创建宿主机持久化目录
mkdir -p /opt/fnos-nas-mcp/workspace
mkdir -p /opt/fnos-nas-mcp/knowledge
mkdir -p /opt/fnos-nas-mcp/pk_data
```

> [!TIP]
> 如果你使用飞牛 OS 的存储池路径（如 `/vol1/1000/docker/fnos-nas-mcp/...`），只需在接下来的 `.env` 中替换对应路径即可，无需修改 `docker-compose.yml`。

---

## 3. 配置 `.env` 环境变量

在仓库根目录复制示例配置：

```bash
cp .env.example .env
```

编辑 `.env`，按你的实际路径和公网域名修改以下 5 个变量：

```ini
# fnos-ops-mcp 挂载的工作区根目录（AI 可读写该目录下的项目）
HOST_WORKSPACE_DIR=/opt/fnos-nas-mcp/workspace

# private-knowledge-mcp 挂载的知识库目录
KNOWLEDGE_DIR=/opt/fnos-nas-mcp/knowledge

# private-knowledge-mcp 的审计日志与签名密钥持久化目录
PK_DATA_DIR=/opt/fnos-nas-mcp/pk_data

# 两个服务对外暴露的公网 HTTPS 域名（供生成带外直传下载/上传链接）
PUBLIC_MCP_URL=https://mcp.example.com
PUBLIC_RAG_URL=https://rag.example.com
```

### 环境变量详细说明

| 变量名 | 所属服务 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `HOST_WORKSPACE_DIR` | `fnos-ops-mcp` | `/opt/fnos-nas-mcp/workspace` | 宿主机映射进容器 `/workspace` 的路径，同时用于向宿主机展示真实路径 |
| `PUBLIC_MCP_URL` | `fnos-ops-mcp` | `https://mcp.example.com` | 用于 `create_transfer_url` 生成外部可访问的 `/transfer/*` 直传 URL |
| `DOCKER_PROXY_URL` | `fnos-ops-mcp` | `http://docker-proxy:2375` | 内部 Docker Proxy 地址，通常保持默认 |
| `KNOWLEDGE_DIR` | `private-knowledge-mcp` | `/opt/fnos-nas-mcp/knowledge` | 知识库根目录（支持 `.md`, `.txt`, `.pdf`, `.docx`, `.xlsx` 及代码文件） |
| `PK_DATA_DIR` | `private-knowledge-mcp` | `/opt/fnos-nas-mcp/pk_data` | 存放 `kb_audit.log` 与 `.transfer_secret` |
| `PUBLIC_RAG_URL` | `private-knowledge-mcp` | `https://rag.example.com` | 用于 `kb_create_transfer_url` 生成直传链接 |

---

## 4. 构建并启动容器

分别启动两个服务的 Compose 栈：

```bash
# 启动 fnos-ops-mcp（含 docker-socket-proxy、fnos_ops_mcp 与 fnos_blender_worker）
cd fnos-ops-mcp
docker compose --env-file ../.env up -d --build

# 若 NAS 配有 NVIDIA GPU（已装 nvidia-container-toolkit）且需要 Cycles CUDA/OptiX 加速，请叠加 GPU 配置启动：
# docker compose -f docker-compose.yml -f docker-compose.gpu.yml --env-file ../.env up -d --build

# 启动 private-knowledge-mcp
cd ../private-knowledge-mcp
docker compose --env-file ../.env up -d --build
```

检查容器运行状态：

```bash
docker ps --filter "name=fnos_ops_mcp|gemini_docker_proxy|private_knowledge_mcp"
```

正常情况下以下容器均应处于 `Up` 状态：
* `gemini_docker_proxy`（限制 64MB 内存，仅开放安全的容器生命周期只读/启停接口，`EXEC=0`、`SECRETS=0`）
* `fnos_ops_mcp`（监听 `127.0.0.1:8765 -> 8000`）
* `fnos_blender_worker`（独立 Blender 4.2 Sidecar，限制 4GB 内存，仅内网 `8090` 端口互通，防渲染 OOM 拖垮主 MCP）
* `private_knowledge_mcp`（监听 `127.0.0.1:8766 -> 8000`）

---

## 5. 运行本地冒烟测试（Smoke Tests）

启动完成后，务必运行仓库自带的冒烟测试，确认 Streamable HTTP、工具 Schema、检查点与知识库检索全部正常：

```bash
# 验证 fnos-ops-mcp (预期 11/11 PASS, 41 tools)
docker cp fnos-ops-mcp/tests/test_mcp_smoke.py fnos_ops_mcp:/tmp/test_mcp_smoke.py
docker exec -e PYTHONPATH=/app fnos_ops_mcp python3 /tmp/test_mcp_smoke.py

# 验证 private-knowledge-mcp (预期 5/5 PASS, 13 tools)
docker cp private-knowledge-mcp/tests/test_mcp_smoke.py private_knowledge_mcp:/tmp/test_mcp_smoke.py
docker exec -e PYTHONPATH=/app private_knowledge_mcp python3 /tmp/test_mcp_smoke.py
```

看到 `ALL_GMCP_SMOKE_TESTS_PASSED` 与 `ALL_PK_SMOKE_TESTS_PASSED` 即表示 NAS 本地服务已就绪。

---

下一步：**[02. Cloudflare Tunnel 与 Access OAuth 鉴权](./02-Cloudflare-Tunnel-and-Access-OAuth.md)**
