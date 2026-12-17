# fnos-nas-mcp

Production-hardened **Streamable HTTP** MCP server suite for **fnOS / Linux NAS**, designed for remote AI clients (such as Gemini Web with Cloudflare Access OAuth) with strict sandboxing, token-efficiency, and zero-leakage Git/GitHub automation.

## Components

| Service | Directory | Port | Tools | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **`fnos-t440p-ops`** | [`fnos-ops-mcp/`](./fnos-ops-mcp) | `127.0.0.1:8765` | **41** | NAS health & logs, Docker sandbox management (`docker-socket-proxy`), headless **Blender 4.2 Sidecar** 3D modeling/preview/export, AST outline, parallel search, auto-checkpoint + rollback edits, controlled Git (`workspace_git` / `github_repo_*` / `github_release_*`), large-file Range/chunked HTTP transfer, video/image inspection |
| **`PrivateKnowledge`** | [`private-knowledge-mcp/`](./private-knowledge-mcp) | `127.0.0.1:8766` | **13** | Token-optimized private RAG & document server (Markdown/TXT/Code + PDF/DOCX/XLSX with LRU cache), live noisy-leaf directory folding, parallel batch search, signed 0-token HTTP Range & >100MB chunked transfer |

## Quick Deployment

1. Copy `.env.example` to `.env` and adjust `HOST_WORKSPACE_DIR`, `KNOWLEDGE_DIR`, `PK_DATA_DIR`, and your public tunnel domains.
2. Build & start both services:
   ```bash
   cd fnos-ops-mcp && docker compose up -d --build
   cd ../private-knowledge-mcp && docker compose up -d --build
   ```
3. Run built-in smoke tests:
   ```bash
   python3 fnos-ops-mcp/tests/test_mcp_smoke.py
   python3 private-knowledge-mcp/tests/test_mcp_smoke.py
   ```

## Documentation & Setup Guide

* **GitHub Wiki**: [fnos-nas-mcp Wiki](https://github.com/deancyl/fnos-nas-mcp/wiki)
* **In-Repo Docs**: [docs/](./docs/README.md)
