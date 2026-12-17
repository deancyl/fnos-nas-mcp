# Changelog

All notable changes to **fnos-nas-mcp** (`fnos-ops-mcp` & `private-knowledge-mcp`) are documented in this file.

---

## [v0.4.0] - 2026-12-17

### Headless Blender 4.2 Sidecar & 3D Visual Modeling Loop
- **Isolated `blender-worker` Sidecar (`fnos-ops-mcp/blender-worker/`)**: Runs headless Blender `4.2.4` LTS + `xvfb`/`ffmpeg` in a dedicated `4G`-capped container sharing `/workspace` (`1000:1001`), keeping `fnos_ops_mcp` protected from rendering OOMs.
- **3 New MCP Tools (`38 -> 41`)**:
  - `blender_run`: Execute inline `bpy` code or workspace scripts with automatic `.mcp_checkpoints` snapshots and mesh/bbox telemetry.
  - `blender_preview`: Auto-framed `quad` (4-view contact sheet), single-view, or `turntable` MP4 rendering via `WORKBENCH` / `CYCLES` (CPU + OIDN denoising), returning inline `ImageContent` for AI self-inspection.
  - `blender_export`: One-click export to `GLB`, `GLTF`, `FBX`, `OBJ`, or `STL` with modifier application.

---

## [v0.3.0] - 2026-12-16

### Antigravity-Parity Security, Concurrency & Token Efficiency
- **Project Rule Awareness (`workspace_list`, `kb_list`)**: Automatically detects non-symlink `GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules` and injects a single-line `[Project Rules Detected]` reminder (zero overhead when absent).
- **Single-RTT Cold-Start Snapshot (`workspace_list(..., context_snapshot=True)`)**: Returns rule excerpt, `git status/log`, and compact directory tree in one round-trip (`<= 5,000` chars).
- **Global Secret Redaction & Writeback Guard (`fnos-ops-mcp`)**: Redacts common tokens (`ghp_*`, `github_pat_*`, `sk-*`, `AIza*`, `AKIA*`, `Bearer`) on `workspace_read` / `workspace_search` outputs and blocks `[REDACTED` placeholder writebacks (`REDACTED_PLACEHOLDER_WRITEBACK`).
- **CAS Optimistic Concurrency (`expected_sha256`)**: `workspace_read` returns `| sha256:<16hex>`; write/edit tools accept `expected_sha256` to reject conflicting disk modifications.
- **Checkpoint Management (`workspace_fs`)**: Added `action="checkpoints"` and `action="restore_checkpoint"` (0 new tools) to inspect and restore `.mcp_checkpoints/`.

---

## [v0.2.0] - 2026-12-10

### Batch Search, Auto-Rollback Checkpoints, Controlled Git & File Primitives
- **Parallel Multi-Query Search**: Added `queries[]` support to both `workspace_search` (up to 6) and `kb_search` (up to 5) via `ThreadPoolExecutor` with shared Office extraction cache.
- **Auto-Checkpoints & Verify-Fail Rollback**: Added `/workspace/.mcp_checkpoints/` (rolling 50) for write/edit/delete; `workspace_multi_edit` automatically rolls back on non-zero `verify_cmd`.
- **Controlled Git & Repo Lifecycle (`workspace_git`, `github_repo_create`, `github_repo_publish`)**: Owner-scoped GitHub repo creation, structured read-only Git inspection (`status`, `diff`, `log`, `show`, `blame`), `stdin -F -` multiline Chinese commits, checkpoint-backed `restore`, and token-redacted push.
- **File Primitives (`workspace_fs`) & SSRF-Safe HTTP Fetch (`probe_sandbox_http`)**: Added `mkdir`/`move`/`copy`/`delete` and extended `probe_sandbox_http` for `GET`/`HEAD` HTML-to-text fetching.
- **Smoke Test Suites**: Added `tests/test_mcp_smoke.py` for both services (10/10 + 5/5 PASS).

---

## [v0.1.0] - 2026-12-06

### Large-File Streaming Transfers, Video Inspection & Dynamic Token Optimization
- **Out-of-Band Signed HTTP Transfers**: Added `/transfer/download` (HTTP `Range` `206`), `/transfer/upload`, `/transfer/upload_chunk` (`<= 90MB`), `/transfer/commit`, and in-band `*_read_chunk` / `*_write_chunk`.
- **Media Inspection (`fnos-ops-mcp`)**: Added `workspace_image_view` and `workspace_video_inspect` (`ffprobe` + `ffmpeg` 6-frame contact sheet).
- **Dynamic Token Governance (`private-knowledge-mcp`)**: Reduced `DEFAULT_INBAND_CHUNK_BYTES` to `16KB`, tightened `kb_read`/`kb_read_batch`/`kb_search`/`kb_outline` caps, added live noisy-leaf directory folding & `dirs_only` in `kb_list`, and enabled `FastMCP` protocol `instructions`.
