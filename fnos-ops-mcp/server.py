import ast
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
import mimetypes
import urllib.parse
import uuid
from datetime import datetime
from pathlib import Path
import ipaddress
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

import httpx
from mcp.server.fastmcp import FastMCP, Image
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

WORKSPACE_DIR = Path("/workspace").resolve()
TASKS_DIR = WORKSPACE_DIR / ".mcp_tasks"
DOCKER_PROXY_URL = os.environ.get("DOCKER_PROXY_URL", "http://docker-proxy:2375")
BLENDER_WORKER_URL = os.environ.get("BLENDER_WORKER_URL", "http://blender-worker:8090").rstrip("/")
HOST_WORKSPACE_DIR = os.environ.get("HOST_WORKSPACE_DIR", "/path/to/workspace")

PROTECTED_ROOT_FILES = {
    "server.py",
    "Dockerfile",
    "docker-compose.yml",
    "requirements.txt",
    "mcp_audit.log",
    "mcp_audit.log.1",
    ".git-credentials",
    ".mcp_tasks",
    ".mcp_checkpoints",
}
CHECKPOINTS_DIR = WORKSPACE_DIR / ".mcp_checkpoints"
MAX_CHECKPOINTS = 50
MAX_CHECKPOINT_FILE_BYTES = 5 * 1024 * 1024
_CHECKPOINTS_LOCK = threading.Lock()

SENSITIVE_RELATIVE_PREFIXES = (
    "colab-bridge/data/tokens",
    "colab-bridge/data/pending_auth.json",
    ".git-credentials",
    ".mcp_tasks/.transfer_secret",
    ".mcp_checkpoints",
)

TREE_IGNORE_DIRS = {".venv", "node_modules", "__pycache__", ".git", ".cache", ".mcp_tasks", ".mcp_transfer_tmp", ".mcp_checkpoints", "tokens"}
TMP_STAGING_DIR = WORKSPACE_DIR / ".mcp_transfer_tmp"
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "https://mcp.example.com")
LOCAL_BASE_URL = os.environ.get("LOCAL_BASE_URL", "http://127.0.0.1:8765")
MAX_INBAND_CHUNK_BYTES = 512 * 1024
DEFAULT_INBAND_CHUNK_BYTES = 256 * 1024
STREAM_IO_BYTES = 64 * 1024

LOG_SOURCES = {
    "trim_vm_error": Path("/host_logs/trim_vm/error.log"),
    "trim_vm_main": Path("/host_logs/trim_vm/trim.vm.log"),
    "syslog": Path("/host_logs/var_log/syslog"),
    "trim_vm_app": Path("/host_logs/var_log/apps/trim.vm.log"),
    "network_service": Path("/host_logs/trim_sys/network_service.log"),
    "dockermgr": Path("/host_logs/trim_sys/dockermgr.log"),
}

ALLOWED_RESTART_CONTAINERS = {
    "immich_server",
    "immich_machine_learning",
    "immich_redis",
    "metube",
    "searxng",
    "openlist-ultimate",
}

ALLOWED_SANDBOX_IMAGES = {
    "gemini-mcp-gemini-mcp:latest",
    "ghcr.io/astral-sh/uv:python3.12-bookworm-slim",
}

ALLOWED_EXTRA_ENV_KEYS = {"PORT", "LOG_LEVEL", "UV_LINK_MODE", "PYTHONUNBUFFERED"}

HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\.\-]{0,127}$")
CONTAINER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\.\-]{0,63}$")
SANDBOX_NAME_RE = re.compile(r"^sandbox_[a-z0-9_\-]{2,40}$")
TASK_ID_RE = re.compile(r"^[a-f0-9]{8}$")

READ_ONLY_ANNOTATIONS = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)

FNOS_INSTRUCTIONS = (
    "Tips: 1) Pass queries[] to workspace_search for parallel multi-term search; "
    "2) Edits auto-snapshot to .mcp_checkpoints & rollback if verify_cmd fails; "
    "3) Use workspace_fs for mkdir/move/copy/delete; "
    "4) Use workspace_git for status/diff/log/blame/commit/restore, github_repo_create to create repo, "
    "github_repo_publish to push (never shell git push), github_release_* for Releases; "
    "5) Use probe_sandbox_http(url=...) for read-only HTTP/HTML fetch; "
    "6) Use blender_run / blender_preview / blender_export for headless 3D modeling & visual check."
)

mcp = FastMCP(
    "fnos-t440p-ops",
    instructions=FNOS_INSTRUCTIONS,
    host="0.0.0.0",
    port=8000,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
    ),
)

_TASKS_LOCK = threading.Lock()
_AUDIT_LOCK = threading.Lock()
MAX_CONCURRENT_BG_TASKS = 3
MAX_BG_TIMEOUT = 600
MAX_AUDIT_BYTES = 2 * 1024 * 1024
MAX_SAVED_TASKS = 50


@mcp.custom_route("/", methods=["GET", "HEAD"])
async def root_health(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "fnos-t440p-ops"})


def _get_gateway_ip() -> str:
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            cols = line.strip().split()
            if len(cols) >= 3 and cols[1] == "00000000":
                hex_ip = cols[2]
                b = bytes.fromhex(hex_ip)
                return ".".join(str(x) for x in reversed(b))
    except Exception:
        pass
    return "172.23.0.1"


def _proxy_url() -> str:
    return f"http://{_get_gateway_ip()}:7890"


def _audit(action: str, detail: str) -> None:
    try:
        log_file = WORKSPACE_DIR / "mcp_audit.log"
        backup_file = WORKSPACE_DIR / "mcp_audit.log.1"
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with _AUDIT_LOCK:
            if log_file.exists() and log_file.stat().st_size > MAX_AUDIT_BYTES:
                if backup_file.exists():
                    backup_file.unlink()
                log_file.rename(backup_file)
            with log_file.open("a", encoding="utf-8") as f:
                f.write(f"[{ts}] {action}: {detail}\n")
    except Exception:
        pass


def _is_sensitive_rel(rel_posix: str) -> bool:
    norm = rel_posix.strip("/")
    return any(norm == p or norm.startswith(p + "/") for p in SENSITIVE_RELATIVE_PREFIXES)


def _safe_workspace_path(rel_path: str, allow_protected: bool = False, allow_sensitive: bool = False) -> Path:
    clean = rel_path.strip()
    if clean in ("", "."):
        target = WORKSPACE_DIR
    else:
        target = (WORKSPACE_DIR / clean.lstrip("/")).resolve()
    if target != WORKSPACE_DIR and WORKSPACE_DIR not in target.parents:
        raise ValueError("Access denied: path escapes /workspace")
    rel_posix = "." if target == WORKSPACE_DIR else target.relative_to(WORKSPACE_DIR).as_posix()
    if not allow_sensitive and _is_sensitive_rel(rel_posix):
        raise ValueError(f"Access denied: '{rel_posix}' is a protected credential path")
    if not allow_protected and (
        (target.parent == WORKSPACE_DIR and target.name in PROTECTED_ROOT_FILES)
        or rel_posix.startswith(".mcp_tasks")
        or rel_posix.startswith(".mcp_checkpoints")
    ):
        raise ValueError(f"Access denied: '{target.name}' is a protected MCP infrastructure path")
    return target


def _handle_readonly_remove(func, path, _exc_info):
    try:
        os.chmod(path, 0o700)
        func(path)
    except Exception:
        pass


def _save_checkpoint(target: Path, action: str) -> Optional[Path]:
    """Save a pre-modification snapshot under .mcp_checkpoints (rolling max 50)."""
    if not target.exists():
        return None
    try:
        if target.is_file() and target.stat().st_size > MAX_CHECKPOINT_FILE_BYTES:
            return None
        with _CHECKPOINTS_LOCK:
            CHECKPOINTS_DIR.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            tag = f"{ts}_{secrets.token_hex(3)}_{action}_{target.name[:40]}"
            dest = CHECKPOINTS_DIR / tag
            if target.is_dir():
                shutil.copytree(target, dest, symlinks=True, ignore=shutil.ignore_patterns(".git", "node_modules", ".venv", "__pycache__"))
            else:
                shutil.copy2(target, dest)
            # Prune oldest beyond MAX_CHECKPOINTS
            entries = sorted(CHECKPOINTS_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)
            for old_entry in entries[MAX_CHECKPOINTS:]:
                try:
                    if old_entry.is_dir():
                        shutil.rmtree(old_entry, onerror=_handle_readonly_remove)
                    else:
                        old_entry.unlink(missing_ok=True)
                except Exception:
                    pass
            return dest
    except Exception:
        return None


def _restore_checkpoint(ckpt: Optional[Path], target: Path) -> bool:
    if ckpt is None or not ckpt.exists():
        return False
    try:
        if ckpt.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ckpt, target)
            return True
    except Exception:
        return False
    return False


_SECRET_PATTERNS = [
    (re.compile(r"\b(ghp_[A-Za-z0-9]{20,})\b"), "[REDACTED:ghp]"),
    (re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b"), "[REDACTED:github_pat]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b"), "[REDACTED:api_key]"),
    (re.compile(r"\b(AIza[0-9A-Za-z_-]{25,})\b"), "[REDACTED:google_key]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED:aws_key]"),
    (re.compile(r"(Bearer\s+)([A-Za-z0-9._\-]{24,})"), r"\1[REDACTED:bearer]"),
]


def _redact_secrets(text: str) -> str:
    if not text:
        return text
    out = text
    try:
        _, gh_tok = _get_github_auth()
        if gh_tok and gh_tok in out:
            out = out.replace(gh_tok, "[REDACTED:gh_token]")
    except Exception:
        pass
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _contains_redacted_placeholder(text: str) -> bool:
    return "[REDACTED" in (text or "")


def _file_sha256_16(fp: Path) -> str:
    try:
        if not fp.is_file() or fp.stat().st_size > 20 * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with fp.open("rb") as f:
            while True:
                buf = f.read(65536)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()[:16]
    except Exception:
        return ""


def _check_cas_sha256(fp: Path, expected_sha256: str) -> Optional[str]:
    exp = (expected_sha256 or "").strip().lower()
    if not exp or not fp.exists():
        return None
    actual = _file_sha256_16(fp)
    if not actual:
        return None
    if not (actual == exp[:16] or exp.startswith(actual)):
        return f"Conflict: file changed on disk (expected={exp[:16]}, actual={actual}); re-read before editing."
    return None


def _detect_rule_files(dir_path: Path) -> List[str]:
    hits: List[str] = []
    for name in ("GEMINI.md", "AGENTS.md", "CLAUDE.md", ".cursorrules"):
        rp = dir_path / name
        try:
            if rp.is_file() and not rp.is_symlink():
                hits.append(name)
        except OSError:
            pass
    return hits


def _sandbox_env(use_proxy: bool = True) -> Dict[str, str]:
    env = {
        "PATH": "/workspace/.venv/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "UV_CACHE_DIR": "/workspace/.cache/uv",
        "NPM_CONFIG_CACHE": "/workspace/.cache/npm",
        "PIP_CACHE_DIR": "/workspace/.cache/pip",
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "NO_PROXY": "localhost,127.0.0.1,docker-proxy,sandbox_minimax_webui",
        "no_proxy": "localhost,127.0.0.1,docker-proxy,sandbox_minimax_webui",
    }
    if use_proxy:
        p = _proxy_url()
        env["HTTP_PROXY"] = p
        env["HTTPS_PROXY"] = p
        env["http_proxy"] = p
        env["https_proxy"] = p
    return env


def _validate_sandbox_cmd(command: str) -> Optional[str]:
    if not command or not command.strip():
        return "Empty command"
    if len(command) > 2000:
        return "Command too long (max 2000 chars)"
    for forbidden in ("/app/", "/host_logs", "sudo ", "su ", "chmod 777 /", ".git-credentials", "data/tokens", ".mcp_tasks"):
        if forbidden in command:
            return f"Blocked forbidden token: {forbidden.strip()}"
    return None


def _ensure_tasks_dir() -> None:
    TASKS_DIR.mkdir(parents=True, exist_ok=True)
    # Prune oldest task files if exceeding MAX_SAVED_TASKS
    metas = sorted(TASKS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old_meta in metas[MAX_SAVED_TASKS:]:
        tid = old_meta.stem
        old_meta.unlink(missing_ok=True)
        (TASKS_DIR / f"{tid}.log").unlink(missing_ok=True)


def _save_task_meta(task_id: str, meta: dict) -> None:
    _ensure_tasks_dir()
    (TASKS_DIR / f"{task_id}.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")


def _load_task_meta(task_id: str) -> Optional[dict]:
    p = TASKS_DIR / f"{task_id}.json"
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _running_bg_count() -> int:
    if not TASKS_DIR.is_dir():
        return 0
    cnt = 0
    for p in TASKS_DIR.glob("*.json"):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if d.get("status") == "running":
                pid = d.get("pgid")
                if pid and Path(f"/proc/{pid}").exists():
                    cnt += 1
                else:
                    d["status"] = "interrupted"
                    p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass
    return cnt


def _launch_process_with_wait(command: str, rel_cwd: str, wait_sec: int, use_proxy: bool) -> str:
    err = _validate_sandbox_cmd(command)
    if err:
        _audit("cmd_blocked", f"{err} | {command[:120]}")
        return f"Blocked: {err}"
    try:
        cwd = _safe_workspace_path(rel_cwd, allow_protected=True)
        if not cwd.is_dir():
            return "Invalid rel_cwd: not a directory"
    except Exception as e:
        return f"Error: {e}"

    with _TASKS_LOCK:
        running = _running_bg_count()
        if running >= MAX_CONCURRENT_BG_TASKS:
            return f"Too many concurrent background tasks ({running}/{MAX_CONCURRENT_BG_TASKS}). Check get_task_status('list')."
        task_id = uuid.uuid4().hex[:8]
        log_path = TASKS_DIR / f"{task_id}.log"
        meta = {
            "task_id": task_id,
            "status": "running",
            "command": command,
            "cwd": rel_cwd,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "finished_at": None,
            "exit_code": None,
            "pgid": None,
        }
        _save_task_meta(task_id, meta)

    log_file = log_path.open("w+", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        ["/bin/sh", "-c", command],
        cwd=str(cwd),
        env=_sandbox_env(use_proxy=use_proxy),
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    meta["pgid"] = proc.pid
    _save_task_meta(task_id, meta)
    _audit("workspace_run_start", f"id={task_id}, cwd={rel_cwd}, wait={wait_sec}s, cmd={command[:120]}")

    def _finalize_after_wait():
        try:
            rc = proc.wait(timeout=MAX_BG_TIMEOUT)
            status = "done"
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
            rc = -1
            status = "timeout"
        finally:
            log_file.close()
        with _TASKS_LOCK:
            m = _load_task_meta(task_id) or meta
            m["status"] = status
            m["exit_code"] = rc
            m["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _save_task_meta(task_id, m)

    if wait_sec <= 0:
        threading.Thread(target=_finalize_after_wait, daemon=True).start()
        return f"Started background task: task_id={task_id} (check with get_task_status('{task_id}'))"

    try:
        rc = proc.wait(timeout=wait_sec)
        log_file.flush()
        log_file.seek(0)
        output = log_file.read()
        log_file.close()
        with _TASKS_LOCK:
            meta["status"] = "done"
            meta["exit_code"] = rc
            meta["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _save_task_meta(task_id, meta)
        return f"ExitCode: {rc}\n" + output[-12000:]
    except subprocess.TimeoutExpired:
        threading.Thread(target=_finalize_after_wait, daemon=True).start()
        log_file.flush()
        log_file.seek(0)
        partial = log_file.read()[-4000:]
        return (
            f"Still running after {wait_sec}s; seamlessly promoted to background task.\n"
            f"task_id={task_id}\n"
            f"Use get_task_status('{task_id}') to inspect completion/output.\n"
            f"--- PARTIAL OUTPUT ---\n{partial}"
        )


# ==================== MCP Resources & Prompts (Agent Brain) ====================

@mcp.resource("workspace://agent-context")
def get_agent_context() -> str:
    """工作区环境全景、目录结构、运行容器及 Agent 开发规范（类似 GEMINI.md）。"""
    projects = []
    for p in sorted(WORKSPACE_DIR.iterdir()):
        if p.is_dir() and p.name not in TREE_IGNORE_DIRS and not p.name.startswith("."):
            projects.append(p.name)
    return (
        "# FNOS T440P Agent Environment Brief\n"
        "- Workspace: /workspace (mapped from /path/to/workspace)\n"
        f"- Active subprojects: {', '.join(projects) or '(none)'}\n"
        "- Runtime: Python 3.12, uv, Node.js 18, npm, Git 2.39, ripgrep, ffmpeg 5.1\n"
        f"- Outbound proxy (auto-injected in workspace_run): {_proxy_url()}\n"
        "- Security rules:\n"
        "  1. Credentials under colab-bridge/data/tokens and .git-credentials are hardware-blocked.\n"
        "  2. Never run paid Colab Pro GPUs without explicit user confirmation.\n"
        "  3. Always verify edits: py_compile + node --check + unittest before finishing.\n"
        "  4. Use workspace_outline before reading large files; use workspace_multi_edit(..., verify_cmd=...) to batch edits and checks.\n"
        "  5. Use manage_sandbox_container(..., verify_port=8788) to restart and verify WebUI in one call.\n"
        "  6. Use github_repo_create to create owned GitHub repos, github_repo_publish for git add/commit/tag/push (never read .git-credentials or run git push via shell), and github_release_list / github_release_create / github_release_upload_asset for GitHub Releases.\n"
        "  7. For large or binary files, use workspace_file_stat / workspace_read_chunk / workspace_write_chunk, workspace_create_transfer_url (HTTP Range + chunked upload), or workspace_fetch_url (direct server-side resume download).\n"
    )


@mcp.prompt()
def fnos_agent(task_goal: str) -> str:
    """以高效 VPS Agent 模式（类似 Antigravity/Codex）执行飞牛工作区开发或运维任务。"""
    return (
        f"你正在通过 fnos-t440p-ops MCP 操作飞牛 NAS 安全开发沙箱（/workspace）。\n"
        f"当前目标：{task_goal}\n\n"
        "执行准则（节省往返、闭环验证）：\n"
        "1. 调研代码先用 workspace_list(depth=2) / workspace_search / workspace_outline，再用 workspace_read 读取精准行段。\n"
        "2. 修改代码优先使用 workspace_multi_edit（可一次性传入多处替换及 verify_cmd 在单次调用内完成语法/测试校验）。\n"
        "3. 执行命令用 workspace_run（默认等待 12 秒，超时会自动无感转后台返回 task_id；长日志用 get_task_status 增量读取）。\n"
        "4. 若重启沙箱服务（如 sandbox_minimax_webui），直接在 manage_sandbox_container 传入 verify_port=8788 一次完成重启+日志+HTTP探活。\n"
        "5. 涉及联网超时先调 proxy_list_and_test('Google') 查延迟，必要时 proxy_switch_node 切换低延迟节点（仅动 Google 组不影响整机网络）。\n"
        "6. 需要新建本人 GitHub 仓库并绑定远程时，直接调用 github_repo_create；提交代码、打标签或推送调用 github_repo_publish（安全托管凭证、自动防泄漏与敏感文件过滤）；发布 Release 或上传产物用 github_release_create / github_release_list / github_release_upload_asset。\n"
        "7. 传输大文件或二进制文件时，优先使用 workspace_file_stat + workspace_read_chunk / workspace_write_chunk 分片传输，或用 workspace_create_transfer_url 生成带外 HTTP 断点续传直传/直下链接，或用 workspace_fetch_url 直接在服务端拉取远端大文件。"
    )


# ==================== 1. NAS 状态、存储快照与网络排障工具 ====================

@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_nas_health() -> str:
    """只读检查 T440P 飞牛 NAS 的 CPU 负载、温度、内存/Swap 状态。"""
    lines = []
    try:
        lines.append(f"CPU LoadAvg: {Path('/proc/loadavg').read_text().strip()}")
    except Exception as e:
        lines.append(f"LoadAvg error: {e}")

    try:
        temps = []
        for tz in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
            tfile = tz / "temp"
            typefile = tz / "type"
            if tfile.exists():
                val = int(tfile.read_text().strip()) / 1000.0
                tname = typefile.read_text().strip() if typefile.exists() else tz.name
                temps.append(f"{tname}: {val:.1f}°C")
        lines.append("Temperatures: " + (", ".join(temps) if temps else "unavailable"))
    except Exception as e:
        lines.append(f"Temp error: {e}")

    try:
        meminfo = {}
        for row in Path("/proc/meminfo").read_text().splitlines():
            k, v = row.split(":", 1)
            meminfo[k.strip()] = int(v.strip().split()[0]) // 1024
        lines.append(
            f"Memory(MB): Total={meminfo.get('MemTotal')}, Avail={meminfo.get('MemAvailable')}, "
            f"SwapTotal={meminfo.get('SwapTotal')}, SwapFree={meminfo.get('SwapFree')}"
        )
    except Exception as e:
        lines.append(f"Memory error: {e}")

    _audit("get_nas_health", "ok")
    return "\n".join(lines)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_host_storage_summary() -> str:
    """只读获取宿主机存储空间（/ 和 /vol1~4）、挂载选项以及关键业务目录的权限/属主快照（每分钟更新）。"""
    snap = Path("/host_logs/var_log/mcp_host_snapshot.txt")
    if not snap.exists():
        return "Snapshot not ready yet (wait up to 1 minute)"
    try:
        data = snap.read_text(encoding="utf-8", errors="replace")
        _audit("get_host_storage_summary", "ok")
        return data[:8000]
    except Exception as e:
        return f"Error reading snapshot: {e}"


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def check_lan_network(target_host: str, port: Optional[int] = None) -> str:
    """
    排除局域网或外部网络连通性问题（只读）。
    target_host: 目标 IP 或域名（如 192.168.x.1 或 api.github.com）
    port: 可选，测试 TCP 端口是否可达（1-65535）
    """
    if not HOST_RE.match(target_host):
        return "Invalid host format"

    out = [f"Target: {target_host}"]
    try:
        out.append(f"DNS Resolved: {socket.gethostbyname(target_host)}")
    except Exception as e:
        out.append(f"DNS Resolve Failed: {e}")

    try:
        res = subprocess.run(["ping", "-c", "3", "-W", "2", target_host], capture_output=True, text=True, timeout=10)
        out.append("Ping:\n" + (res.stdout.strip() or res.stderr.strip()))
    except Exception as e:
        out.append(f"Ping error: {e}")

    if port is not None:
        if not (1 <= port <= 65535):
            return "Invalid port range"
        try:
            with socket.create_connection((target_host, port), timeout=3):
                out.append(f"TCP {target_host}:{port} -> OPEN")
        except Exception as e:
            out.append(f"TCP {target_host}:{port} -> CLOSED/TIMEOUT ({e})")

    _audit("check_lan_network", f"host={target_host}, port={port}")
    return "\n".join(out)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def list_containers() -> str:
    """通过只读安全代理列出飞牛 NAS 上所有 Docker 容器的状态。"""
    try:
        r = httpx.get(f"{DOCKER_PROXY_URL}/containers/json?all=1", timeout=5.0)
        r.raise_for_status()
        lines = []
        for c in r.json():
            names = ",".join(n.lstrip("/") for n in c.get("Names", []))
            lines.append(f"{names} | {c.get('State')} | {c.get('Status')} | {c.get('Image')}")
        _audit("list_containers", f"count={len(lines)}")
        return "\n".join(sorted(lines))
    except Exception as e:
        _audit("list_containers_err", str(e))
        return f"Docker proxy error: {e}"


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_container_logs(container_name: str, lines: int = 50) -> str:
    """只读查看指定 Docker 容器的最近日志（最多 200 行）。"""
    if not CONTAINER_RE.match(container_name):
        return "Invalid container name"
    lines = max(1, min(lines, 200))
    try:
        r = httpx.get(
            f"{DOCKER_PROXY_URL}/containers/{container_name}/logs",
            params={"stdout": "true", "stderr": "true", "tail": str(lines)},
            timeout=8.0,
        )
        r.raise_for_status()
        raw = r.content
        cleaned = []
        i = 0
        while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1 : i + 4] == b"\x00\x00\x00":
            size = int.from_bytes(raw[i + 4 : i + 8], "big")
            i += 8
            cleaned.append(raw[i : i + size].decode("utf-8", errors="replace"))
            i += size
        text = "".join(cleaned) if cleaned else raw.decode("utf-8", errors="replace")
        _audit("get_container_logs", f"container={container_name}, lines={lines}")
        return text[-8000:] if len(text) > 8000 else text
    except Exception as e:
        _audit("get_container_logs_err", f"{container_name}: {e}")
        return f"Failed to get logs for {container_name}: {e}"


@mcp.tool()
def restart_safe_container(container_name: str) -> str:
    """
    受控修复：仅允许重启白名单内的业务容器（禁止重启 cloudflared/baota/immich_postgres）。
    允许列表: immich_server, immich_machine_learning, immich_redis, metube, searxng, openlist-ultimate
    """
    if container_name not in ALLOWED_RESTART_CONTAINERS:
        _audit("restart_denied", container_name)
        return f"Denied: '{container_name}' is not in allowed restart whitelist: {sorted(ALLOWED_RESTART_CONTAINERS)}"
    try:
        r = httpx.post(f"{DOCKER_PROXY_URL}/containers/{container_name}/restart", timeout=20.0)
        r.raise_for_status()
        _audit("restart_safe_container", container_name)
        return f"Successfully restarted {container_name}"
    except Exception as e:
        _audit("restart_err", f"{container_name}: {e}")
        return f"Failed to restart {container_name}: {e}"


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def read_system_log(source: str, lines: int = 50, keyword: str = "") -> str:
    """
    只读查看白名单系统/应用日志。
    source 可选值: trim_vm_error, trim_vm_main, syslog, trim_vm_app, network_service, dockermgr
    """
    if source not in LOG_SOURCES:
        return f"Invalid source. Choose from: {list(LOG_SOURCES.keys())}"
    path = LOG_SOURCES[source]
    if not path.exists():
        return f"Log file not found: {path}"
    lines = max(1, min(lines, 200))
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            all_lines = f.readlines()
        if keyword:
            all_lines = [l for l in all_lines if keyword.lower() in l.lower()]
        tail = "".join(all_lines[-lines:])
        _audit("read_system_log", f"source={source}, lines={lines}, keyword={keyword}")
        return tail[-8000:] if tail else "(no matching lines)"
    except Exception as e:
        _audit("read_system_log_err", f"{source}: {e}")
        return f"Error reading {source}: {e}"


# ==================== 2. 沙箱工作区文件、AST 大纲与原子多编辑工具 ====================

@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_list(rel_path: str = ".", depth: int = 1, context_snapshot: bool = False) -> str:
    """
    List /workspace directory (depth 1-4). Auto-detects GEMINI.md/AGENTS.md; set context_snapshot=True for single-RTT cold-start brief.
    """
    try:
        target = _safe_workspace_path(rel_path, allow_protected=True)
        if not target.is_dir():
            return "Not a directory"
        depth = max(1, min(depth, 4))
        out = []

        def _walk(d: Path, level: int, prefix: str):
            try:
                children = sorted(d.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
            except Exception:
                return
            for p in children[:120]:
                if p.name in TREE_IGNORE_DIRS:
                    continue
                rel = p.relative_to(WORKSPACE_DIR).as_posix()
                if _is_sensitive_rel(rel):
                    continue
                if p.is_dir():
                    out.append(f"{prefix}{p.name}/")
                    if level < depth and len(out) < 300:
                        _walk(p, level + 1, prefix + "  ")
                else:
                    out.append(f"{prefix}{p.name} ({p.stat().st_size}B)")
                if len(out) >= 300:
                    out.append("... (truncated at 300 entries)")
                    return

        _walk(target, 1, "")
        rules = _detect_rule_files(target)
        if not context_snapshot:
            _audit("workspace_list", f"{rel_path} depth={depth}")
            if rules:
                out.insert(0, f"[Project Rules Detected] {', '.join(rules)} — read and follow before editing.")
            return "\n".join(out) if out else "(empty)"

        # Cold-start single-RTT snapshot <= 5000 chars
        parts: List[str] = [f"=== Snapshot: {rel_path} ==="]
        if rules:
            parts.append(f"[Project Rules Detected] {', '.join(rules)}")
            first_rule = target / rules[0]
            try:
                r_lines = first_rule.read_text(encoding="utf-8", errors="replace").splitlines()[:20]
                parts.append(f"--- {rules[0]} (top 20 lines) ---\n" + "\n".join(ln[:140] for ln in r_lines))
            except Exception:
                pass
        if (target / ".git").exists():
            try:
                gs = subprocess.run(["git", "-C", str(target), "-c", "safe.directory=*", "status", "-sb"], capture_output=True, text=True, timeout=5)
                gl = subprocess.run(["git", "-C", str(target), "-c", "safe.directory=*", "log", "-n5", "--oneline"], capture_output=True, text=True, timeout=5)
                parts.append("--- Git ---\n" + _redact_secrets((gs.stdout or "").strip()) + "\n" + _redact_secrets((gl.stdout or "").strip()))
            except Exception:
                pass
        parts.append("--- Tree ---\n" + ("\n".join(out[:40]) if out else "(empty)"))
        _audit("workspace_list", f"{rel_path} snapshot=True")
        return "\n\n".join(parts)[:5000]
    except Exception as e:
        return f"Error: {e}"


_OUTLINE_CACHE_LOCK = threading.Lock()
_OUTLINE_CACHE: "OrderedDict[tuple, str]" = OrderedDict()
_OUTLINE_CACHE_MAX = 24


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_outline(rel_path: str) -> str:
    """
    快速提取代码文件骨架（类、函数、路由、关键定义及行号范围），带基于 mtime+size 的 LRU 缓存，大幅节省 Token。
    """
    try:
        target = _safe_workspace_path(rel_path, allow_protected=True)
        if not target.is_file():
            return "File not found"
        st = target.stat()
        ckey = (str(target), st.st_mtime_ns, st.st_size)
        with _OUTLINE_CACHE_LOCK:
            cached = _OUTLINE_CACHE.get(ckey)
            if cached is not None:
                _OUTLINE_CACHE.move_to_end(ckey)
                _audit("workspace_outline", f"{rel_path} (cached)")
                return cached

        src_txt = target.read_text(encoding="utf-8", errors="replace")
        lines = src_txt.splitlines()
        out = [f"File: {rel_path} ({len(lines)} lines)"]
        if target.suffix == ".py":
            tree = ast.parse(src_txt, filename=str(target))
            for node in ast.walk(tree):
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    kind = "class" if isinstance(node, ast.ClassDef) else "def"
                    out.append(f"L{node.lineno}-L{getattr(node, 'end_lineno', node.lineno)}: {kind} {node.name}")
            out[1:] = sorted(out[1:], key=lambda s: int(s.split("-")[0][1:]))
        else:
            pat = re.compile(r"^\s*(export\s+)?(async\s+)?(function\s+\w+|class\s+\w+|const\s+\w+\s*=|@media\b|<section\b|<div\s+id=)")
            for idx, line in enumerate(lines, start=1):
                if pat.search(line):
                    out.append(f"L{idx}: {line.strip()[:100]}")
        res = "\n".join(out[:200])
        with _OUTLINE_CACHE_LOCK:
            _OUTLINE_CACHE[ckey] = res
            _OUTLINE_CACHE.move_to_end(ckey)
            while len(_OUTLINE_CACHE) > _OUTLINE_CACHE_MAX:
                _OUTLINE_CACHE.popitem(last=False)
        _audit("workspace_outline", rel_path)
        return res
    except Exception as e:
        return f"Outline error: {e}"


def _count_lines_fast(fp: Path) -> int:
    cnt = 0
    last_byte = b""
    with fp.open("rb") as f:
        while True:
            buf = f.read(1024 * 1024)
            if not buf:
                break
            cnt += buf.count(b"\n")
            last_byte = buf[-1:]
    if fp.stat().st_size > 0 and last_byte != b"\n":
        cnt += 1
    return cnt


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_read(rel_path: str, start_line: int = 1, end_line: int = 300) -> str:
    """流式按行读取 /workspace 内文件指定行范围（O(1) 内存，最多每次 400 行 / 64KB；禁止读取密钥目录）。"""
    try:
        target = _safe_workspace_path(rel_path, allow_protected=True)
        if not target.is_file():
            return "File not found"
        start_line = max(1, start_line)
        end_line = max(start_line, min(end_line, start_line + 399))
        selected: List[str] = []
        last_line_no = 0
        with target.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                last_line_no = idx
                if idx < start_line:
                    continue
                if idx > end_line:
                    break
                clean_line = line.rstrip("\r\n")
                selected.append(f"{idx}: {clean_line}")
        if not selected and start_line > last_line_no and last_line_no > 0:
            return f"File {rel_path} only has {last_line_no} lines (requested start_line={start_line})."
        size = target.stat().st_size
        total_desc = str(_count_lines_fast(target)) if size <= 20 * 1024 * 1024 else f"streamed ({size} bytes)"
        sha16 = _file_sha256_16(target)
        sha_tag = f" | sha256:{sha16}" if sha16 else ""
        out = _redact_secrets("\n".join(selected))
        _audit("workspace_read", f"{rel_path}:{start_line}-{end_line}")
        return f"Total lines: {total_desc}{sha_tag}\n" + out[:65536]
    except Exception as e:
        return f"Error: {e}"


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_read_batch(
    items: Optional[List[Dict[str, Any]]] = None,
    paths: Optional[List[str]] = None,
    default_start_line: int = 1,
    default_end_line: int = 120,
) -> str:
    """
    单次 JSON-RPC 往返批量读取多个 /workspace 文件片段（大幅降低公网 RTT，禁止读取密钥目录）：
    - 可传 paths=["a.py", "b.py"]
    - 或传 items=[{"rel_path": "a.py", "start_line": 1, "end_line": 80}]
    单次最多 12 个文件，总输出限制在 30,000 字符内。
    """
    targets: List[Dict[str, Any]] = []
    if items:
        targets.extend(items[:12])
    elif paths:
        for p in paths[:12]:
            targets.append({"rel_path": p, "start_line": default_start_line, "end_line": default_end_line})
    else:
        return "Error: provide either 'items' or 'paths'."

    out_parts: List[str] = []
    total_chars = 0
    budget = 30000
    for it in targets:
        rp = str(it.get("rel_path") or it.get("path") or "").strip()
        if not rp:
            continue
        s_line = int(it.get("start_line", default_start_line))
        e_line = int(it.get("end_line", default_end_line))
        res = workspace_read(rp, start_line=s_line, end_line=e_line)
        block = f"===== {rp} =====\n{res}"
        if total_chars + len(block) > budget and out_parts:
            out_parts.append(f"... (batch truncated at {budget} chars budget)")
            break
        out_parts.append(block[:budget - total_chars])
        total_chars += len(out_parts[-1])

    _audit("workspace_read_batch", f"count={len(targets)}, chars={total_chars}")
    return "\n\n".join(out_parts)


def _workspace_search_single(pat: str, target: Path) -> Tuple[List[str], bool]:
    cmd = [
        "rg", "-n", "--threads", "4", "--max-count", "40", "--max-filesize", "5M",
        "--glob", "!**/tokens/**", "--glob", "!**/.git-credentials",
        "--glob", "!**/.venv/**", "--glob", "!**/node_modules/**",
        "--glob", "!**/.git/**", "--glob", "!**/__pycache__/**",
        "--glob", "!**/.mcp_tasks/**", "--glob", "!**/.mcp_transfer_tmp/**",
        "--glob", "!**/.mcp_checkpoints/**",
        "--glob", "!*.7z", "--glob", "!*.zip", "--glob", "!*.png", "--glob", "!*.jpg",
        "--glob", "!*.mp4", "--glob", "!*.db", "--glob", "!*.sqlite*", "--glob", "!*.pyc",
        pat, str(target),
    ]
    timed_out = False
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        stdout = res.stdout or ""
    except subprocess.TimeoutExpired as te:
        timed_out = True
        stdout = (te.stdout or b"").decode("utf-8", errors="replace") if isinstance(te.stdout, bytes) else (te.stdout or "")
    lines = [ln[:240] for ln in stdout.strip().splitlines()]
    return lines, timed_out


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_search(pattern: str = "", rel_dir: str = ".", queries: Optional[List[str]] = None) -> str:
    """Search /workspace via ripgrep (supports single pattern or parallel queries[] up to 6)."""
    q_list: List[str] = []
    if queries:
        for item in queries[:6]:
            s = str(item or "").strip()
            if s and s not in q_list:
                q_list.append(s)
    if not q_list:
        p_clean = (pattern or "").strip()
        if p_clean:
            q_list.append(p_clean)
    if not q_list:
        return "Error: provide 'pattern' or 'queries'."

    try:
        target = _safe_workspace_path(rel_dir, allow_protected=True)
        if len(q_list) == 1:
            lines, timed_out = _workspace_search_single(q_list[0], target)
            _audit("workspace_search", f"pattern={q_list[0][:60]} dir={rel_dir}")
            if not lines:
                if timed_out:
                    return f"Search timed out in '{rel_dir}'; narrow down 'rel_dir'."
                return "No matches found"
            out_lines = lines[:120]
            if timed_out:
                out_lines.append("... (partial results: ripgrep timed out; narrow down 'rel_dir')")
            return _redact_secrets("\n".join(out_lines))[:8000]

        with ThreadPoolExecutor(max_workers=min(4, len(q_list))) as pool:
            res_list = list(pool.map(lambda q: _workspace_search_single(q, target), q_list))

        per_q_cap = max(12, 120 // len(q_list))
        blocks: List[str] = []
        for q, (lines, timed_out) in zip(q_list, res_list):
            head = f"=== Query: {q} ({len(lines)} hits) ==="
            if not lines:
                blocks.append(f"{head}\n(no matches{' - timed out' if timed_out else ''})")
            else:
                body = "\n".join(lines[:per_q_cap])
                if timed_out:
                    body += "\n... (partial: timed out)"
                blocks.append(f"{head}\n{body}")
        _audit("workspace_search", f"batch={len(q_list)} dir={rel_dir}")
        out = _redact_secrets("\n\n".join(blocks))
        return out[:8000] + ("\n... (truncated at 8000 chars)" if len(out) > 8000 else "")
    except Exception as e:
        return f"Search error: {e}"


@mcp.tool()
def workspace_write(rel_path: str, content: str, expected_sha256: str = "") -> str:
    """Write or overwrite a file in /workspace (auto-checkpoint, optional expected_sha256 CAS, blocks [REDACTED writeback)."""
    try:
        if _contains_redacted_placeholder(content):
            return "Denied: refusing to write redacted placeholder back to file (REDACTED_PLACEHOLDER_WRITEBACK)."
        target = _safe_workspace_path(rel_path, allow_protected=False)
        cas_err = _check_cas_sha256(target, expected_sha256)
        if cas_err:
            return cas_err
        if target.exists() and target.is_file():
            _save_checkpoint(target, "write")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        _audit("workspace_write", f"{rel_path} ({len(content)} chars)")
        return f"Wrote {len(content)} chars to {rel_path}"
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
def workspace_edit(rel_path: str, old_text: str, new_text: str, expected_sha256: str = "") -> str:
    """局部精准替换 /workspace 内文件中的唯一匹配文本块（单处修改，支持 expected_sha256 并发校验）。"""
    return workspace_multi_edit(rel_path, [{"old_text": old_text, "new_text": new_text}], expected_sha256=expected_sha256)


@mcp.tool()
def workspace_multi_edit(
    rel_path: str,
    edits: List[Dict[str, str]],
    verify_cmd: str = "",
    verify_cwd: str = ".",
    rollback_on_verify_fail: bool = True,
    expected_sha256: str = "",
) -> str:
    """
    Atomic multi-hunk edit with auto-checkpoint, optional expected_sha256 CAS, and auto-rollback if verify_cmd fails.
    """
    if not edits:
        return "Error: edits list cannot be empty"
    try:
        for idx, item in enumerate(edits, start=1):
            if _contains_redacted_placeholder(item.get("new_text", "")):
                return f"Denied at edit #{idx}: refusing to write redacted placeholder back to file (REDACTED_PLACEHOLDER_WRITEBACK)."
        target = _safe_workspace_path(rel_path, allow_protected=False)
        if not target.is_file():
            return "File not found"
        cas_err = _check_cas_sha256(target, expected_sha256)
        if cas_err:
            return cas_err
        content = target.read_text(encoding="utf-8", errors="replace")
        updated = content
        for idx, item in enumerate(edits, start=1):
            old_t = item.get("old_text", "")
            new_t = item.get("new_text", "")
            if not old_t:
                return f"Error at edit #{idx}: empty old_text"
            cnt = updated.count(old_t)
            if cnt == 0:
                return f"Aborted (no changes written): edit #{idx} old_text not found"
            if cnt > 1:
                return f"Aborted (no changes written): edit #{idx} matched {cnt} times"
            updated = updated.replace(old_t, new_t, 1)

        ckpt = _save_checkpoint(target, "edit")
        target.write_text(updated, encoding="utf-8")
        _audit("workspace_multi_edit", f"{rel_path} ({len(edits)} hunks)")
        msg = f"Successfully applied {len(edits)} edit(s) to {rel_path}"
        if ckpt:
            msg += f" (checkpoint: {ckpt.name})"

        v_cmd = verify_cmd.strip()
        if v_cmd:
            err = _validate_sandbox_cmd(v_cmd)
            if err:
                return f"{msg}\n--- VERIFY BLOCKED ---\n{err}"
            v_dir = _safe_workspace_path(verify_cwd, allow_protected=True)
            if not v_dir.is_dir():
                return f"{msg}\n--- VERIFY ERROR ---\nInvalid verify_cwd: {verify_cwd}"
            try:
                vr = subprocess.run(
                    ["/bin/sh", "-c", v_cmd],
                    cwd=str(v_dir),
                    env=_sandbox_env(use_proxy=True),
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                v_out = ((vr.stdout or "") + "\n" + (vr.stderr or "")).strip()[-6000:]
                if vr.returncode != 0 and rollback_on_verify_fail and ckpt is not None:
                    restored = _restore_checkpoint(ckpt, target)
                    rb_note = f"[AUTO-ROLLED BACK {rel_path} to {ckpt.name}]" if restored else "[ROLLBACK FAILED]"
                    return f"{msg}\n{rb_note}\n--- VERIFY FAILED (rc={vr.returncode}) ---\n{v_out}"
                msg += f"\n--- VERIFY (rc={vr.returncode}) ---\n{v_out}"
            except subprocess.TimeoutExpired as te:
                t_out = ((te.stdout or b"").decode("utf-8", errors="replace") if isinstance(te.stdout, bytes) else (te.stdout or ""))[-3000:]
                msg += f"\n--- VERIFY TIMED OUT (>20s) ---\n{t_out}"
        return msg
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
def workspace_delete(rel_path: str) -> str:
    """删除 /workspace 内的文件或子目录（删前自动备份至 .mcp_checkpoints，禁止删除保护路径）。"""
    try:
        target = _safe_workspace_path(rel_path, allow_protected=False)
        if target == WORKSPACE_DIR:
            return "Denied: cannot delete /workspace root"
        if not target.exists():
            return "Path not found"
        ckpt = _save_checkpoint(target, "delete")
        if target.is_dir():
            shutil.rmtree(target, onerror=_handle_readonly_remove)
        else:
            target.unlink()
        _audit("workspace_delete", rel_path)
        return f"Deleted: {rel_path}" + (f" (checkpoint: {ckpt.name})" if ckpt else "")
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
def workspace_fs(action: str, src: str = "", dst: str = "", overwrite: bool = False) -> str:
    """Controlled file management & checkpoints in /workspace: action in 'mkdir'|'move'|'copy'|'delete'|'checkpoints'|'restore_checkpoint'."""
    act = (action or "").strip().lower()
    if act not in ("mkdir", "move", "copy", "delete", "checkpoints", "restore_checkpoint"):
        return "Error: action must be 'mkdir', 'move', 'copy', 'delete', 'checkpoints', or 'restore_checkpoint'."
    try:
        if act == "checkpoints":
            if not CHECKPOINTS_DIR.is_dir():
                return "(no checkpoints)"
            flt = (src or "").strip().lower()
            entries = sorted(CHECKPOINTS_DIR.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)
            rows: List[str] = []
            for e in entries:
                if flt and flt not in e.name.lower():
                    continue
                kind = "DIR" if e.is_dir() else f"{e.stat().st_size}B"
                rows.append(f"{e.name} ({kind})")
                if len(rows) >= 20:
                    break
            return "\n".join(rows) if rows else "(no matching checkpoints)"

        if act == "restore_checkpoint":
            ckpt_q = (src or "").strip()
            if not ckpt_q or not (dst or "").strip():
                return "Error: 'src' (checkpoint name/prefix) and 'dst' (target rel_path) are required."
            if not CHECKPOINTS_DIR.is_dir():
                return "Error: no checkpoints directory."
            matches = [e for e in CHECKPOINTS_DIR.iterdir() if e.name == ckpt_q or e.name.startswith(ckpt_q)]
            if not matches:
                return f"Checkpoint not found: {ckpt_q}"
            if len(matches) > 1 and not any(e.name == ckpt_q for e in matches):
                return f"Ambiguous checkpoint prefix '{ckpt_q}': {[e.name for e in matches[:5]]}"
            ckpt_p = next((e for e in matches if e.name == ckpt_q), matches[0])
            dst_p = _safe_workspace_path(dst, allow_protected=False)
            if dst_p == WORKSPACE_DIR:
                return "Denied: cannot restore over /workspace root"
            if dst_p.exists():
                _save_checkpoint(dst_p, "pre_restore")
            if ckpt_p.is_dir():
                if dst_p.exists():
                    shutil.rmtree(dst_p, onerror=_handle_readonly_remove)
                shutil.copytree(ckpt_p, dst_p, symlinks=True)
            else:
                dst_p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ckpt_p, dst_p)
            _audit("workspace_fs", f"restore_checkpoint {ckpt_p.name} -> {dst}")
            return f"Restored '{ckpt_p.name}' -> '{dst}'"

        if not (src or "").strip():
            return f"Error: 'src' is required for '{act}'."
        src_p = _safe_workspace_path(src, allow_protected=False)
        if act == "mkdir":
            src_p.mkdir(parents=True, exist_ok=True)
            _audit("workspace_fs", f"mkdir {src}")
            return f"Created directory: {src}"

        if act == "delete":
            return workspace_delete(src)

        if not src_p.exists():
            return f"Source not found: {src}"
        if not (dst or "").strip():
            return f"Error: 'dst' is required for '{act}'."
        dst_p = _safe_workspace_path(dst, allow_protected=False)
        if dst_p == WORKSPACE_DIR:
            return "Denied: cannot overwrite /workspace root"

        if dst_p.exists():
            if not overwrite:
                return f"Destination already exists: {dst} (set overwrite=True to replace)"
            _save_checkpoint(dst_p, f"{act}_overwrite")
            if dst_p.is_dir():
                shutil.rmtree(dst_p, onerror=_handle_readonly_remove)
            else:
                dst_p.unlink()

        dst_p.parent.mkdir(parents=True, exist_ok=True)
        if act == "move":
            shutil.move(str(src_p), str(dst_p))
            _audit("workspace_fs", f"move {src} -> {dst}")
            return f"Moved '{src}' -> '{dst}'"
        else:
            if src_p.is_dir():
                shutil.copytree(src_p, dst_p, symlinks=True)
            else:
                shutil.copy2(src_p, dst_p)
            _audit("workspace_fs", f"copy {src} -> {dst}")
            return f"Copied '{src}' -> '{dst}'"
    except Exception as e:
        return f"FS error: {e}"


# ==================== 3. 自适应前后台沙箱执行器 ====================

@mcp.tool()
def workspace_run(command: str, rel_cwd: str = ".", wait_sec: int = 12, use_proxy: bool = True) -> str:
    """
    在 /workspace 沙箱内智能执行命令（自动注入代理与 NO_PROXY，防孤儿进程泄漏）。
    wait_sec（0-20s，默认 12s）：在时间内完成直接返回输出；超时未结束则自动无感转为持久化后台任务并返回 task_id。
    """
    wait_sec = max(0, min(wait_sec, 20))
    return _launch_process_with_wait(command, rel_cwd, wait_sec=wait_sec, use_proxy=use_proxy)


@mcp.tool()
def start_bg_task(command: str, rel_cwd: str = ".", use_proxy: bool = True) -> str:
    """立即在后台异步启动长任务并返回 task_id（等价于 workspace_run(..., wait_sec=0)）。"""
    return _launch_process_with_wait(command, rel_cwd, wait_sec=0, use_proxy=use_proxy)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_task_status(task_id: str, tail_lines: int = 120) -> str:
    """
    只读查询持久化后台任务状态与日志。传入 task_id='list' 可列出最近任务列表。
    """
    _ensure_tasks_dir()
    if task_id == "list":
        metas = sorted(TASKS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:15]
        if not metas:
            return "(no tasks)"
        rows = []
        for p in metas:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                rows.append(f"{d['task_id']} | {d['status']} | rc={d.get('exit_code')} | {d['started_at']} | {d['command'][:60]}")
            except Exception:
                pass
        return "\n".join(rows)

    if not TASK_ID_RE.match(task_id):
        return "Invalid task_id (expected 8-char hex or 'list')"
    meta = _load_task_meta(task_id)
    if not meta:
        return f"Task '{task_id}' not found"
    log_path = TASKS_DIR / f"{task_id}.log"
    tail_lines = max(10, min(tail_lines, 300))
    output = ""
    if log_path.is_file():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        output = "\n".join(lines[-tail_lines:])[-16000:]
    return (
        f"task_id: {task_id}\n"
        f"status: {meta['status']}\n"
        f"exit_code: {meta.get('exit_code')}\n"
        f"started_at: {meta.get('started_at')} | finished_at: {meta.get('finished_at')}\n"
        f"--- OUTPUT (last {tail_lines} lines) ---\n{output}"
    )


# ==================== 4. 受控新建/管理沙箱 Docker 容器与探活 ====================

@mcp.tool()
def create_sandbox_container(
    name: str,
    workdir_rel: str,
    command: str,
    host_port: int,
    container_port: int,
    image: str = "gemini-mcp-gemini-mcp:latest",
    bind_lan: bool = False,
    replace_existing: bool = True,
    use_proxy: bool = True,
    extra_env: Optional[Dict[str, str]] = None,
) -> str:
    """
    安全新建并启动一个受限沙箱业务容器（容器名必须以 'sandbox_' 开头，仅挂载 /workspace 子目录，非 root 运行，内存限额 1.5GB）。
    """
    if not SANDBOX_NAME_RE.match(name):
        return "Denied: name must match ^sandbox_[a-z0-9_-]{2,40}$"
    if image not in ALLOWED_SANDBOX_IMAGES:
        return f"Denied: image not in whitelist {sorted(ALLOWED_SANDBOX_IMAGES)}"
    if not (8100 <= host_port <= 8999) or not (1 <= container_port <= 65535):
        return "Denied: host_port must be in 8100-8999"

    try:
        sub = _safe_workspace_path(workdir_rel, allow_protected=True)
        if not sub.is_dir():
            return f"Invalid workdir_rel: '{workdir_rel}' is not a directory"
        rel_clean = sub.relative_to(WORKSPACE_DIR).as_posix()
        host_mount = HOST_WORKSPACE_DIR if rel_clean == "." else f"{HOST_WORKSPACE_DIR}/{rel_clean}"
    except Exception as e:
        return f"Path error: {e}"

    err = _validate_sandbox_cmd(command)
    if err:
        return f"Blocked command: {err}"

    if replace_existing:
        httpx.post(f"{DOCKER_PROXY_URL}/containers/{name}/stop", timeout=10.0)
        httpx.delete(f"{DOCKER_PROXY_URL}/containers/{name}", timeout=10.0)

    env_list = [
        "TZ=Asia/Shanghai",
        "HOME=/tmp",
        "PATH=/workspace/example-project/.venv/bin:/usr/local/bin:/usr/bin:/bin",
        f"NO_PROXY=localhost,127.0.0.1,docker-proxy,{name}",
        f"no_proxy=localhost,127.0.0.1,docker-proxy,{name}",
    ]
    if use_proxy:
        p = _proxy_url()
        env_list.extend([f"HTTP_PROXY={p}", f"HTTPS_PROXY={p}", f"http_proxy={p}", f"https_proxy={p}"])
    if extra_env:
        for k, v in extra_env.items():
            if k not in ALLOWED_EXTRA_ENV_KEYS:
                return f"Denied extra_env key '{k}'; allowed: {sorted(ALLOWED_EXTRA_ENV_KEYS)}"
            env_list.append(f"{k}={v}")

    bind_ip = "0.0.0.0" if bind_lan else "127.0.0.1"
    c_port_key = f"{container_port}/tcp"
    payload = {
        "Image": image,
        "Cmd": ["/bin/sh", "-c", command],
        "WorkingDir": f"/workspace/{rel_clean}" if rel_clean != "." else "/workspace",
        "User": "1000:1001",
        "Env": env_list,
        "ExposedPorts": {c_port_key: {}},
        "HostConfig": {
            "Binds": [
                f"{host_mount}:/workspace/{rel_clean}:rw" if rel_clean != "." else f"{host_mount}:/workspace:rw",
                f"{HOST_WORKSPACE_DIR}/colab-bridge:/workspace/colab-bridge:rw",
            ],
            "PortBindings": {
                c_port_key: [{"HostIp": bind_ip, "HostPort": str(host_port)}]
            },
            "Memory": 1536 * 1024 * 1024,
            "NanoCpus": 1500000000,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "RestartPolicy": {"Name": "unless-stopped"},
            "NetworkMode": "gemini-mcp_mcp_internal",
        },
    }

    try:
        r = httpx.post(f"{DOCKER_PROXY_URL}/containers/create", params={"name": name}, json=payload, timeout=15.0)
        if r.status_code >= 400:
            return f"Create failed ({r.status_code}): {r.text}"
        cid = r.json().get("Id", "")[:12]
        r2 = httpx.post(f"{DOCKER_PROXY_URL}/containers/{name}/start", timeout=15.0)
        if r2.status_code >= 400:
            return f"Created ({cid}) but start failed ({r2.status_code}): {r2.text}"
        _audit("create_sandbox_container", f"name={name}, port={bind_ip}:{host_port}->{container_port}, dir={rel_clean}, proxy={use_proxy}")
        return f"Started sandbox container '{name}' ({cid}) on {bind_ip}:{host_port} -> {container_port}"
    except Exception as e:
        return f"Docker API error: {e}"


@mcp.tool()
def manage_sandbox_container(
    name: str,
    action: str,
    verify_port: int = 0,
    verify_path: str = "/",
) -> str:
    """
    启停或删除 'sandbox_' 开头容器（action: start/stop/restart/remove）。
    若 action 为 start/restart 且传入 verify_port（如 8788），将自动等待 2 秒后一并返回最新 30 行日志与 HTTP 探活结果。
    """
    if not SANDBOX_NAME_RE.match(name):
        _audit("manage_sandbox_denied", f"{name} {action}")
        return "Denied: can only manage containers whose name starts with 'sandbox_'"
    if action not in ("start", "stop", "restart", "remove"):
        return "Invalid action. Choose from: start, stop, restart, remove"
    try:
        if action == "remove":
            httpx.post(f"{DOCKER_PROXY_URL}/containers/{name}/stop", timeout=10.0)
            r = httpx.delete(f"{DOCKER_PROXY_URL}/containers/{name}", timeout=10.0)
        else:
            r = httpx.post(f"{DOCKER_PROXY_URL}/containers/{name}/{action}", timeout=15.0)
        if r.status_code >= 400:
            return f"Action '{action}' failed ({r.status_code}): {r.text}"
        _audit("manage_sandbox_container", f"{action} {name} (verify_port={verify_port})")
        out = f"Successfully executed '{action}' on {name}"
        if action in ("start", "restart") and verify_port > 0:
            time.sleep(2)
            logs = get_container_logs(name, lines=30)
            probe = probe_sandbox_http(name, verify_port, verify_path)
            out += f"\n--- LOGS (last 30) ---\n{logs}\n--- HTTP PROBE ---\n{probe}"
        return out
    except Exception as e:
        return f"Docker API error: {e}"


class _TextHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip = 0
        self.parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg"):
            self._skip += 1
        elif t in ("p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg") and self._skip > 0:
            self._skip -= 1
        elif t in ("p", "div", "h1", "h2", "h3", "h4", "h5", "h6"):
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip == 0 and data:
            self.parts.append(data)


def _html_to_clean_text(html_body: str) -> str:
    parser = _TextHTMLParser()
    parser.feed(html_body)
    raw = "".join(parser.parts)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
    cleaned = "\n".join(ln for ln in lines if ln)
    return re.sub(r"\n{3,}", "\n\n", cleaned)


def _is_blocked_ssrf_host(host: str) -> bool:
    h = host.strip().lower()
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal", "docker-proxy"):
        return True
    if SANDBOX_NAME_RE.match(h):
        return False
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        try:
            for res in socket.getaddrinfo(h, None):
                ip = ipaddress.ip_address(res[4][0])
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    return True
        except Exception:
            pass
    return False


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def probe_sandbox_http(
    container_name: str = "",
    port: int = 0,
    path: str = "/",
    url: str = "",
    method: str = "GET",
    strip_html: bool = True,
    max_chars: int = 6000,
) -> str:
    """Read-only HTTP probe for sandbox_* containers OR external GET/HEAD URL fetch (SSRF-safe, HTML->text)."""
    m = (method or "GET").strip().upper()
    if m not in ("GET", "HEAD"):
        return "Denied: only GET and HEAD are allowed."
    cap = max(500, min(int(max_chars), 12000))

    raw_url = (url or "").strip()
    use_proxy = False
    if raw_url:
        parsed = urllib.parse.urlparse(raw_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return "Invalid url: must be http:// or https://"
        if _is_blocked_ssrf_host(parsed.hostname):
            return f"Denied (SSRF guard): host '{parsed.hostname}' is blocked; use container_name='sandbox_*' for sandbox services."
        target_url = raw_url
        use_proxy = not SANDBOX_NAME_RE.match(parsed.hostname)
    else:
        if not SANDBOX_NAME_RE.match(container_name):
            return "Denied: container_name must start with 'sandbox_' (or provide url)"
        if not (1 <= port <= 65535):
            return "Invalid port"
        if not path.startswith("/"):
            path = "/" + path
        target_url = f"http://{container_name}:{port}{path}"

    t0 = time.monotonic()
    try:
        client_kwargs = {"timeout": 12.0, "trust_env": False, "follow_redirects": True}
        if use_proxy:
            client_kwargs["proxy"] = _proxy_url()
        with httpx.Client(**client_kwargs) as client:
            r = client.request(m, target_url)
        ms = int((time.monotonic() - t0) * 1000)
        ctype = r.headers.get("content-type", "")
        if m == "HEAD":
            body = "\n".join(f"{k}: {v}" for k, v in list(r.headers.items())[:25])
        else:
            raw_txt = r.text
            body = _html_to_clean_text(raw_txt) if (strip_html and "html" in ctype.lower()) else raw_txt
        _audit("probe_sandbox_http", f"{m} {target_url[:100]} -> {r.status_code} ({ms}ms)")
        return f"URL: {target_url}\nStatus: {r.status_code} ({ms}ms) | Type: {ctype[:60]}\nBody:\n{body[:cap]}"
    except Exception as e:
        ms = int((time.monotonic() - t0) * 1000)
        _audit("probe_sandbox_http_err", f"{target_url[:100]} -> {e}")
        return f"URL: {target_url}\nError ({ms}ms): {e}"


# ==================== 5. 受控代理测速与节点切换 ====================

@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def proxy_list_and_test(
    group: str = "",
    test_url: str = "https://colab.research.google.com/favicon.ico",
) -> str:
    """
    只读列出宿主机 mihomo 代理组并对指定组内节点并发测速（不暴露任何密钥或订阅配置）。
    group 留空时列出所有 Selector 代理组及当前选中节点；填入组名（如 'Google' 或 'Aladdin Network'）则对组内节点测速。
    """
    gw = f"http://{_get_gateway_ip()}:9099"
    try:
        if not group.strip():
            r = httpx.get(f"{gw}/groups", timeout=8.0, trust_env=False)
            r.raise_for_status()
            data = r.json()
            lines = []
            for g in data.get("groups", []):
                if g.get("type") == "Selector":
                    lines.append(f"{g['name']} | now={g.get('now')} | nodes={len(g.get('nodes', []))}")
            _audit("proxy_list_groups", f"count={len(lines)}")
            return "\n".join(lines) if lines else "No Selector groups found"

        r = httpx.get(f"{gw}/test", params={"group": group, "url": test_url}, timeout=25.0, trust_env=False)
        data = r.json()
        if not data.get("ok"):
            return f"Proxy test error: {data.get('error')}"
        lines = [f"Group: {data['group']} (now: {data['now']}) | URL: {data['test_url']}"]
        for item in data.get("results", []):
            d = f"{item['delay_ms']}ms" if item["delay_ms"] is not None else f"FAIL({item.get('error')})"
            lines.append(f"  {item['node']}: {d}")
        _audit("proxy_test_group", f"group={group}, count={len(data.get('results', []))}")
        return "\n".join(lines)
    except Exception as e:
        return f"Proxy gateway error: {e}"


@mcp.tool()
def proxy_switch_node(group: str, node: str) -> str:
    """
    受控切换宿主机 mihomo 指定 Selector 代理组的出站节点（带前置测活、黑名单拦截与失败自动回滚）。
    建议优先仅切换 'Google' 组以保持整机网络及隧道稳定。
    """
    gw = f"http://{_get_gateway_ip()}:9099"
    try:
        r = httpx.post(f"{gw}/select", json={"group": group, "node": node}, timeout=15.0, trust_env=False)
        data = r.json()
        if not data.get("ok"):
            _audit("proxy_switch_denied", f"{group} -> {node}: {data.get('error')}")
            return f"Switch failed: {data.get('error')}"
        _audit("proxy_switch_node", f"{group} -> {node}")
        return f"Switched '{group}' from '{data.get('previous')}' to '{node}' (verified OK)"
    except Exception as e:
        return f"Proxy gateway error: {e}"



# ==================== 5. GitHub Release 受控工具（零 Token 泄露） ====================

_GH_PART_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_MAX_GH_ASSET_BYTES = 200 * 1024 * 1024


def _get_github_auth() -> tuple[str, str]:
    creds_path = WORKSPACE_DIR / ".git-credentials"
    if not creds_path.exists():
        raise ValueError("GitHub credentials not configured on server (.git-credentials missing)")
    for raw in creds_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = urllib.parse.urlparse(line)
        if parsed.hostname and parsed.hostname.lower().endswith("github.com") and parsed.password:
            user = urllib.parse.unquote(parsed.username or "")
            token = urllib.parse.unquote(parsed.password)
            if user and token:
                return user, token
    raise ValueError("No valid github.com token found in .git-credentials")


def _sanitize_gh(text: str, token: str) -> str:
    if not token:
        return text
    return text.replace(token, "[REDACTED]")


def _resolve_github_repo(repo: str, project_dir: str, auth_user: str, remote: str = "origin") -> tuple[str, str]:
    raw_repo = (repo or "").strip()
    remote_clean = (remote or "origin").strip()
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", remote_clean):
        raise ValueError(f"Invalid git remote name: {remote}")
    if not raw_repo and project_dir:
        proj_path = _safe_workspace_path(project_dir)
        if not proj_path.is_dir():
            raise ValueError(f"project_dir is not a directory: {project_dir}")
        res = subprocess.run(
            ["git", "-C", str(proj_path), "remote", "get-url", remote_clean],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            raise ValueError(f"Failed to read git origin remote in '{project_dir}': {res.stderr.strip()}")
        raw_repo = res.stdout.strip()

    if not raw_repo:
        raise ValueError("Please provide 'repo' (e.g. 'deancyl/repo-name') or 'project_dir'")

    if "github.com" in raw_repo:
        m = re.search(r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?/?$", raw_repo)
        if not m:
            raise ValueError(f"Cannot parse GitHub owner/repo from remote: {raw_repo}")
        owner, name = m.group(1), m.group(2)
    elif "/" in raw_repo:
        parts = raw_repo.strip("/").split("/")
        if len(parts) != 2:
            raise ValueError(f"Invalid repo format '{raw_repo}', expected 'owner/repo'")
        owner, name = parts[0], parts[1].removesuffix(".git")
    else:
        owner, name = auth_user, raw_repo.removesuffix(".git")

    if not _GH_PART_RE.match(owner) or not _GH_PART_RE.match(name):
        raise ValueError(f"Invalid GitHub repo identifier: {owner}/{name}")
    if owner.lower() != auth_user.lower():
        raise ValueError(f"Access denied: only repositories under '{auth_user}' are allowed (got '{owner}')")
    return owner, name


def _github_request(method: str, url: str, token: str, timeout: float = 30.0, **kwargs) -> httpx.Response:
    headers = dict(kwargs.pop("headers", {}) or {})
    headers.setdefault("Authorization", f"Bearer {token}")
    headers.setdefault("Accept", "application/vnd.github+json")
    headers.setdefault("X-GitHub-Api-Version", "2022-11-28")
    headers.setdefault("User-Agent", "fnos-t440p-mcp")

    try:
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=True) as client:
            return client.request(method, url, headers=headers, **kwargs)
    except httpx.RequestError:
        with httpx.Client(timeout=timeout, proxy=_proxy_url(), trust_env=False, follow_redirects=True) as client:
            return client.request(method, url, headers=headers, **kwargs)


def _upload_release_asset(upload_url_tpl: str, file_path: Path, asset_name: str, token: str) -> Dict[str, Any]:
    base_upload = upload_url_tpl.split("{", 1)[0]
    name = asset_name.strip() or file_path.name
    upload_url = f"{base_upload}?name={urllib.parse.quote(name)}"
    mime_type, _ = mimetypes.guess_type(name)
    content_type = mime_type or "application/octet-stream"
    data = file_path.read_bytes()
    r = _github_request(
        "POST",
        upload_url,
        token,
        timeout=120.0,
        headers={"Content-Type": content_type},
        content=data,
    )
    if r.status_code not in (200, 201):
        raise RuntimeError(f"Asset upload '{name}' failed ({r.status_code}): {r.text[:400]}")
    return r.json()


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def github_release_list(repo: str = "", project_dir: str = "", limit: int = 10) -> str:
    """
    列出指定 GitHub 仓库的 Releases（自动使用受保护凭证，绝不泄露 Token）。
    可传 repo='owner/repo'，或传 project_dir='example-project' 自动从 git origin 推断。
    """
    limit = max(1, min(limit, 30))
    token = ""
    try:
        auth_user, token = _get_github_auth()
        owner, name = _resolve_github_repo(repo, project_dir, auth_user)
        r = _github_request("GET", f"https://api.github.com/repos/{owner}/{name}/releases?per_page={limit}", token)
        if r.status_code != 200:
            return _sanitize_gh(f"GitHub API error ({r.status_code}): {r.text[:500]}", token)
        items = r.json()
        _audit("github_release_list", f"repo={owner}/{name}, count={len(items)}")
        if not items:
            return f"No releases found for {owner}/{name}."
        lines = [f"Releases for {owner}/{name} (showing {len(items)}):"]
        for rel in items:
            flags = []
            if rel.get("draft"):
                flags.append("DRAFT")
            if rel.get("prerelease"):
                flags.append("PRE")
            flag_str = f" [{','.join(flags)}]" if flags else ""
            assets = rel.get("assets") or []
            asset_desc = ", ".join(f"{a.get('name')}({a.get('size', 0)}B)" for a in assets) or "none"
            lines.append(
                f"- {rel.get('tag_name')}{flag_str} | {rel.get('name') or ''} | "
                f"published={rel.get('published_at') or rel.get('created_at')} | assets: {asset_desc}\n"
                f"  {rel.get('html_url')}"
            )
        return "\n".join(lines)
    except Exception as e:
        return _sanitize_gh(f"Error listing releases: {e}", token)


@mcp.tool()
def github_release_create(
    tag: str,
    repo: str = "",
    project_dir: str = "",
    title: str = "",
    notes: str = "",
    notes_file: str = "",
    target_commitish: str = "",
    draft: bool = False,
    prerelease: bool = False,
    generate_notes: bool = True,
    assets: Optional[List[str]] = None,
) -> str:
    """
    创建 GitHub Release 并可选上传 /workspace 下的构建产物附件（安全托管凭证，Token 永不进入子进程或输出）。
    参数：
    - tag: 版本标签（如 v1.0.0）
    - repo: 'owner/repo'；若留空则通过 project_dir 自动读取 git origin
    - notes / notes_file: 发布说明正文或 /workspace 内说明文件相对路径
    - target_commitish: 目标分支或 commit SHA（留空则用默认分支）
    - generate_notes: 当未传 notes/notes_file 时是否自动生成 GitHub Release Notes
    - assets: 需要随 Release 一起上传的 /workspace 内文件相对路径列表
    """
    tag_clean = (tag or "").strip()
    if not tag_clean:
        return "Error: 'tag' is required."

    token = ""
    try:
        auth_user, token = _get_github_auth()
        owner, name = _resolve_github_repo(repo, project_dir, auth_user)

        body = notes or ""
        if notes_file:
            nf_path = _safe_workspace_path(notes_file)
            if not nf_path.is_file():
                return f"Error: notes_file not found: {notes_file}"
            body = nf_path.read_text(encoding="utf-8", errors="replace")

        resolved_assets: List[Path] = []
        for a in (assets or []):
            ap = _safe_workspace_path(a)
            if not ap.is_file():
                return f"Error: asset file not found: {a}"
            size = ap.stat().st_size
            if size > _MAX_GH_ASSET_BYTES:
                return f"Error: asset '{a}' exceeds max allowed size (200MB): {size} bytes"
            resolved_assets.append(ap)

        payload: Dict[str, Any] = {
            "tag_name": tag_clean,
            "name": (title or tag_clean).strip(),
            "draft": bool(draft),
            "prerelease": bool(prerelease),
            "generate_notes": bool(generate_notes) if not body else False,
        }
        if body:
            payload["body"] = body
        if target_commitish and target_commitish.strip():
            payload["target_commitish"] = target_commitish.strip()

        r = _github_request(
            "POST",
            f"https://api.github.com/repos/{owner}/{name}/releases",
            token,
            timeout=30.0,
            json=payload,
        )
        if r.status_code not in (200, 201):
            return _sanitize_gh(f"GitHub Release creation failed ({r.status_code}): {r.text[:600]}", token)

        rel = r.json()
        upload_url_tpl = rel.get("upload_url", "")
        uploaded: List[str] = []
        upload_errors: List[str] = []
        for ap in resolved_assets:
            try:
                ares = _upload_release_asset(upload_url_tpl, ap, ap.name, token)
                uploaded.append(f"{ares.get('name')} ({ares.get('size', 0)} bytes)")
            except Exception as ue:
                upload_errors.append(_sanitize_gh(str(ue), token))

        _audit(
            "github_release_create",
            f"repo={owner}/{name}, tag={tag_clean}, draft={draft}, assets_ok={len(uploaded)}, assets_err={len(upload_errors)}",
        )
        out = [
            f"Created Release {tag_clean} for {owner}/{name}",
            f"URL: {rel.get('html_url')}",
            f"ID: {rel.get('id')} | draft={rel.get('draft')} | prerelease={rel.get('prerelease')}",
        ]
        if uploaded:
            out.append("Uploaded assets: " + ", ".join(uploaded))
        if upload_errors:
            out.append("Asset upload errors:\n  " + "\n  ".join(upload_errors))
        return "\n".join(out)
    except Exception as e:
        return _sanitize_gh(f"Error creating release: {e}", token)


@mcp.tool()
def github_release_upload_asset(
    tag: str,
    file_path: str,
    repo: str = "",
    project_dir: str = "",
    asset_name: str = "",
    replace: bool = True,
) -> str:
    """
    向已存在的 GitHub Release（按 tag 查找）上传或替换单个附件文件。
    """
    tag_clean = (tag or "").strip()
    if not tag_clean:
        return "Error: 'tag' is required."

    token = ""
    try:
        auth_user, token = _get_github_auth()
        owner, name = _resolve_github_repo(repo, project_dir, auth_user)
        ap = _safe_workspace_path(file_path)
        if not ap.is_file():
            return f"Error: file not found: {file_path}"
        if ap.stat().st_size > _MAX_GH_ASSET_BYTES:
            return "Error: file exceeds max allowed size (200MB)"

        r = _github_request(
            "GET",
            f"https://api.github.com/repos/{owner}/{name}/releases/tags/{urllib.parse.quote(tag_clean)}",
            token,
        )
        if r.status_code != 200:
            return _sanitize_gh(f"Release tag '{tag_clean}' not found ({r.status_code}): {r.text[:400]}", token)
        rel = r.json()
        target_name = asset_name.strip() or ap.name

        if replace:
            for existing in (rel.get("assets") or []):
                if existing.get("name") == target_name and existing.get("id"):
                    _github_request(
                        "DELETE",
                        f"https://api.github.com/repos/{owner}/{name}/releases/assets/{existing['id']}",
                        token,
                    )

        ares = _upload_release_asset(rel.get("upload_url", ""), ap, target_name, token)
        _audit("github_release_upload_asset", f"repo={owner}/{name}, tag={tag_clean}, asset={target_name}")
        return (
            f"Uploaded asset '{ares.get('name')}' ({ares.get('size', 0)} bytes) to {owner}/{name}@{tag_clean}\n"
            f"Download URL: {ares.get('browser_download_url')}"
        )
    except Exception as e:
        return _sanitize_gh(f"Error uploading asset: {e}", token)


_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,119}$")
_SENSITIVE_GIT_FILE_PATTERNS = (
    ".git-credentials",
    ".mcp_tasks",
    "mcp_audit.log",
    "data/tokens",
    "local_config.json",
)


def _is_sensitive_git_file(rel_posix: str) -> bool:
    norm = rel_posix.strip("/")
    low = norm.lower()
    base = Path(norm).name.lower()
    if base == ".env" or base.startswith(".env."):
        return True
    if base.endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    return any(p in low for p in _SENSITIVE_GIT_FILE_PATTERNS)


@mcp.tool()
def workspace_git(
    project_dir: str,
    action: str = "status",
    files: Optional[List[str]] = None,
    message: str = "",
    ref: str = "",
    path: str = "",
    branch: str = "",
    staged: bool = False,
    limit: int = 20,
    remote: str = "origin",
) -> str:
    """
    Antigravity-grade controlled Git tool (no shell escaping, token-redacted):
    - Read-only: status, diff, log, show, blame, branch_list, tag_list, stash_list, remote_list
    - Local/sync: stage, unstage, commit (stdin -F -), restore (auto-checkpoint), switch, branch_create, stash_push, stash_pop, stash_apply, fetch, pull
    (Use github_repo_create / github_repo_publish for repo creation & push).
    """
    act = (action or "status").strip().lower()
    valid_acts = {
        "status", "diff", "log", "show", "blame", "branch_list", "tag_list", "stash_list", "remote_list",
        "stage", "unstage", "commit", "restore", "switch", "branch_create",
        "stash_push", "stash_pop", "stash_apply", "fetch", "pull",
    }
    if act not in valid_acts:
        return f"Error: unsupported action '{act}'. Valid: {sorted(valid_acts)}"

    token = ""
    try:
        try:
            auth_user, token = _get_github_auth()
        except Exception:
            auth_user, token = "fnos-user", ""

        proj_path = _safe_workspace_path(project_dir)
        if not (proj_path / ".git").exists():
            return f"Error: '{project_dir}' is not a git repository."

        env = _sandbox_env(use_proxy=True)
        env["GIT_TERMINAL_PROMPT"] = "0"

        def _run_git(args: List[str], stdin_text: Optional[str] = None, timeout: float = 25.0) -> subprocess.CompletedProcess:
            cmd = [
                "git", "-C", str(proj_path),
                "-c", "safe.directory=*",
                "-c", "http.version=HTTP/1.1",
                "-c", f"credential.helper=store --file={WORKSPACE_DIR / '.git-credentials'}",
            ] + args
            return subprocess.run(cmd, env=env, input=stdin_text, capture_output=True, text=True, timeout=timeout)

        def _clean_rel(raw_f: str) -> str:
            rel_f = str(raw_f or "").strip().lstrip("/")
            tf = (proj_path / rel_f).resolve()
            if tf != proj_path and proj_path not in tf.parents:
                raise ValueError(f"Path '{raw_f}' escapes project_dir")
            return tf.relative_to(proj_path).as_posix()

        def _identity_args() -> List[str]:
            r_un = _run_git(["config", "--get", "user.name"], timeout=5.0)
            r_ue = _run_git(["config", "--get", "user.email"], timeout=5.0)
            u_name = r_un.stdout.strip() if r_un.returncode == 0 and r_un.stdout.strip() else auth_user
            u_email = r_ue.stdout.strip() if r_ue.returncode == 0 and r_ue.stdout.strip() else f"{auth_user}@users.noreply.github.com"
            return ["-c", f"user.name={u_name}", "-c", f"user.email={u_email}"]

        lim = max(1, min(int(limit), 100))

        # --- Read-only actions ---
        if act == "status":
            r = _run_git(["status", "-sb"])
        elif act == "diff":
            args = ["diff"]
            if staged:
                args.append("--cached")
            if ref.strip():
                args.append(ref.strip())
            if path.strip():
                args.extend(["--", _clean_rel(path)])
            r = _run_git(args)
        elif act == "log":
            args = ["log", f"-n{lim}", "--oneline", "--decorate"]
            if path.strip():
                args.extend(["--", _clean_rel(path)])
            r = _run_git(args)
        elif act == "show":
            args = ["show", "--stat", ref.strip() or "HEAD"]
            if path.strip():
                args.extend(["--", _clean_rel(path)])
            r = _run_git(args)
        elif act == "blame":
            if not path.strip():
                return "Error: 'path' is required for blame."
            rel_p = _clean_rel(path)
            r = _run_git(["blame", "-L", f"1,{lim}", rel_p])
        elif act == "branch_list":
            r = _run_git(["branch", "-a", "-vv"])
        elif act == "tag_list":
            r = _run_git(["tag", "--sort=-v:refname"])
        elif act == "stash_list":
            r = _run_git(["stash", "list"])
        elif act == "remote_list":
            r = _run_git(["remote", "-v"])

        # --- Local & sync actions ---
        elif act == "stage":
            clean_files = [_clean_rel(f) for f in (files or []) if str(f or "").strip()]
            if not clean_files:
                return "Error: provide explicit 'files' list to stage."
            for rf in clean_files:
                if _is_sensitive_git_file(rf):
                    return f"Denied: refusing to stage sensitive file '{rf}'."
            r = _run_git(["add", "--"] + clean_files)
        elif act == "unstage":
            clean_files = [_clean_rel(f) for f in (files or []) if str(f or "").strip()]
            args = ["reset", "HEAD", "--"] + clean_files if clean_files else ["reset", "HEAD"]
            r = _run_git(args)
        elif act == "commit":
            msg = (message or "").strip()
            if not msg:
                return "Error: 'message' is required for commit."
            r = _run_git(_identity_args() + ["commit", "-F", "-"], stdin_text=msg)
        elif act == "restore":
            clean_files = [_clean_rel(f) for f in (files or []) if str(f or "").strip()]
            if not clean_files:
                return "Error: provide explicit 'files' list to restore."
            for rf in clean_files:
                fp = (proj_path / rf).resolve()
                if fp.exists():
                    _save_checkpoint(fp, "git_restore")
            args = ["restore"]
            if staged:
                args.append("--staged")
            args.extend(["--"] + clean_files)
            r = _run_git(args)
        elif act == "switch":
            br = (branch or ref).strip()
            if not br or not _GIT_REF_RE.match(br):
                return f"Error: invalid branch '{br}'."
            r = _run_git(["switch", br])
        elif act == "branch_create":
            br = (branch or ref).strip()
            if not br or not _GIT_REF_RE.match(br):
                return f"Error: invalid branch '{br}'."
            r = _run_git(["switch", "-c", br])
        elif act == "stash_push":
            args = ["stash", "push"]
            if message.strip():
                args.extend(["-m", message.strip()])
            r = _run_git(args)
        elif act == "stash_pop":
            r = _run_git(["stash", "pop"])
        elif act == "stash_apply":
            r = _run_git(["stash", "apply"])
        elif act == "fetch":
            rem = (remote or "origin").strip()
            r = _run_git(["fetch", rem], timeout=45.0)
        elif act == "pull":
            rem = (remote or "origin").strip()
            args = ["pull", "--ff-only", rem]
            if branch.strip():
                args.append(branch.strip())
            r = _run_git(args, timeout=45.0)

        out = _sanitize_gh(((r.stdout or "") + "\n" + (r.stderr or "")).strip(), token)
        _audit("workspace_git", f"dir={project_dir}, action={act}, rc={r.returncode}")
        if r.returncode != 0:
            return f"git {act} failed (rc={r.returncode}):\n{out[:6000]}"
        return (out or f"git {act} OK.")[:8000]
    except Exception as e:
        return _sanitize_gh(f"Git error: {e}", token)


@mcp.tool()
def github_repo_create(
    name: str = "",
    project_dir: str = "",
    description: str = "",
    private: bool = True,
    bind_remote: bool = True,
    remote: str = "origin",
    auto_init: bool = False,
) -> str:
    """
    Create a new GitHub repository under the authenticated owner account (defaults to private=True)
    and optionally initialize/bind the git remote for a project under /workspace (token-redacted).
    """
    token = ""
    try:
        auth_user, token = _get_github_auth()
        proj_path: Optional[Path] = None
        if project_dir and project_dir.strip():
            proj_path = _safe_workspace_path(project_dir)
            if not proj_path.is_dir():
                return f"Error: project_dir is not a directory: {project_dir}"

        repo_name = (name or "").strip()
        if not repo_name and proj_path is not None:
            repo_name = proj_path.name
        if not repo_name:
            return "Error: provide 'name' or 'project_dir'."
        if "/" in repo_name:
            parts = repo_name.strip("/").split("/")
            if len(parts) != 2 or parts[0].lower() != auth_user.lower():
                return f"Access denied: can only create repositories under '{auth_user}' (got '{repo_name}')."
            repo_name = parts[1]
        repo_name = repo_name.removesuffix(".git")
        if not _GH_PART_RE.match(repo_name):
            return f"Error: invalid repository name '{repo_name}'."

        remote_clean = (remote or "origin").strip()
        if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", remote_clean):
            return f"Error: invalid remote name '{remote}'."

        # Check if repo already exists (idempotent)
        r_chk = _github_request("GET", f"https://api.github.com/repos/{auth_user}/{repo_name}", token)
        if r_chk.status_code == 200:
            repo_data = r_chk.json()
            status_line = f"Repository already exists: {repo_data.get('html_url')} (private={repo_data.get('private')})"
        elif r_chk.status_code == 404:
            payload = {
                "name": repo_name,
                "description": (description or "").strip(),
                "private": bool(private),
                "auto_init": bool(auto_init),
            }
            r_cre = _github_request("POST", "https://api.github.com/user/repos", token, timeout=30.0, json=payload)
            if r_cre.status_code not in (200, 201):
                return _sanitize_gh(f"GitHub repo creation failed ({r_cre.status_code}): {r_cre.text[:500]}", token)
            repo_data = r_cre.json()
            status_line = f"Created repository: {repo_data.get('html_url')} (private={repo_data.get('private')})"
        else:
            return _sanitize_gh(f"GitHub API error ({r_chk.status_code}): {r_chk.text[:500]}", token)

        clone_url = f"https://github.com/{auth_user}/{repo_name}.git"
        logs = [status_line, f"Remote URL: {clone_url}"]

        if proj_path is not None and bind_remote:
            if not (proj_path / ".git").exists():
                r_init = subprocess.run(
                    ["git", "-C", str(proj_path), "-c", "safe.directory=*", "init", "-b", "main"],
                    capture_output=True, text=True, timeout=10.0,
                )
                if r_init.returncode != 0:
                    return _sanitize_gh(f"{status_line}\ngit init failed: {r_init.stderr.strip()}", token)
                logs.append("Initialized local git repo (branch=main).")

            r_get = subprocess.run(
                ["git", "-C", str(proj_path), "-c", "safe.directory=*", "remote", "get-url", remote_clean],
                capture_output=True, text=True, timeout=5.0,
            )
            if r_get.returncode != 0:
                r_add = subprocess.run(
                    ["git", "-C", str(proj_path), "-c", "safe.directory=*", "remote", "add", remote_clean, clone_url],
                    capture_output=True, text=True, timeout=5.0,
                )
                if r_add.returncode != 0:
                    return _sanitize_gh(f"{status_line}\ngit remote add failed: {r_add.stderr.strip()}", token)
                logs.append(f"Bound remote '{remote_clean}' -> {clone_url}")
            else:
                cur_url = r_get.stdout.strip()
                logs.append(f"Remote '{remote_clean}' already set to: {cur_url}")

        _audit("github_repo_create", f"repo={auth_user}/{repo_name}, private={private}, dir={project_dir or '-'}")
        return "\n".join(logs)
    except Exception as e:
        return _sanitize_gh(f"Error creating repo: {e}", token)


@mcp.tool()
def github_repo_publish(
    project_dir: str,
    files: Optional[List[str]] = None,
    commit_message: str = "",
    branch: str = "",
    tag: str = "",
    tag_message: str = "",
    push: bool = True,
    remote: str = "origin",
    author_name: str = "",
    author_email: str = "",
) -> str:
    """
    Safe controlled Git tool for owned GitHub repos under /workspace:
    add explicit files -> commit -> optional annotated tag -> optional fast-forward push (owner-scoped, token-redacted, no force-push).
    """
    token = ""
    try:
        auth_user, token = _get_github_auth()
        remote_clean = (remote or "origin").strip()
        owner, name = _resolve_github_repo("", project_dir, auth_user, remote=remote_clean)

        proj_path = _safe_workspace_path(project_dir)
        if not (proj_path / ".git").exists():
            return f"Error: '{project_dir}' is not a git repository."

        env = _sandbox_env(use_proxy=True)
        env["GIT_TERMINAL_PROMPT"] = "0"

        def _git(args: List[str], timeout: float = 30.0) -> subprocess.CompletedProcess:
            cmd = [
                "git",
                "-C", str(proj_path),
                "-c", "safe.directory=*",
                "-c", "http.version=HTTP/1.1",
                "-c", f"credential.helper=store --file={WORKSPACE_DIR / '.git-credentials'}",
            ] + args
            return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)

        # Target branch
        target_branch = (branch or "").strip()
        if not target_branch:
            r_br = _git(["symbolic-ref", "--short", "-q", "HEAD"], timeout=10.0)
            if r_br.returncode == 0 and r_br.stdout.strip():
                target_branch = r_br.stdout.strip()
            else:
                r_br2 = _git(["rev-parse", "--abbrev-ref", "HEAD"], timeout=10.0)
                if r_br2.returncode != 0:
                    return _sanitize_gh(f"Error detecting current branch: {r_br2.stderr.strip()}", token)
                target_branch = r_br2.stdout.strip()
        if target_branch == "HEAD" or not _GIT_REF_RE.match(target_branch) or ".." in target_branch:
            return f"Error: invalid or detached branch '{target_branch}'; pass an explicit branch name."

        # Target tag validation
        tag_clean = (tag or "").strip()
        if tag_clean:
            if not _GIT_REF_RE.match(tag_clean) or ".." in tag_clean:
                return f"Error: invalid tag name '{tag_clean}'."

        logs: List[str] = [f"Repo: {owner}/{name} (dir={project_dir}, branch={target_branch})"]

        # 1. Explicit file staging (never git add -A)
        clean_files: List[str] = []
        for raw_f in (files or []):
            rel_f = str(raw_f or "").strip().lstrip("/")
            if not rel_f:
                continue
            target_f = (proj_path / rel_f).resolve()
            if target_f != proj_path and proj_path not in target_f.parents:
                return f"Denied: file '{raw_f}' escapes project_dir '{project_dir}'."
            rel_inside = target_f.relative_to(proj_path).as_posix()
            if _is_sensitive_git_file(rel_inside):
                return f"Denied: refusing to stage sensitive file '{rel_inside}'."
            clean_files.append(rel_inside)

        if clean_files:
            r_add = _git(["add", "--"] + clean_files, timeout=20.0)
            if r_add.returncode != 0:
                return _sanitize_gh(f"git add failed: {r_add.stderr.strip()}", token)
            logs.append(f"Staged {len(clean_files)} path(s).")

        def _git_identity() -> tuple[str, str]:
            u_name = (author_name or "").strip()
            u_email = (author_email or "").strip()
            if not u_name:
                r_un = _git(["config", "--get", "user.name"], timeout=5.0)
                u_name = r_un.stdout.strip() if r_un.returncode == 0 and r_un.stdout.strip() else auth_user
            if not u_email:
                r_ue = _git(["config", "--get", "user.email"], timeout=5.0)
                u_email = r_ue.stdout.strip() if r_ue.returncode == 0 and r_ue.stdout.strip() else f"{auth_user}@users.noreply.github.com"
            return u_name, u_email

        # 2. Commit if commit_message provided and staged diff exists
        msg_clean = (commit_message or "").strip()
        if msg_clean:
            r_diff = _git(["diff", "--cached", "--quiet"], timeout=10.0)
            if r_diff.returncode == 0:
                logs.append("Commit skipped: no staged changes.")
            elif r_diff.returncode == 1:
                u_name, u_email = _git_identity()
                r_cmt = _git(["-c", f"user.name={u_name}", "-c", f"user.email={u_email}", "commit", "-m", msg_clean], timeout=20.0)
                if r_cmt.returncode != 0:
                    return _sanitize_gh(f"git commit failed: {(r_cmt.stderr or r_cmt.stdout).strip()}", token)
                head_sha = _git(["rev-parse", "--short", "HEAD"], timeout=5.0).stdout.strip()
                logs.append(f"Committed {head_sha}: {msg_clean[:100]}")
            else:
                return _sanitize_gh(f"git diff check failed: {r_diff.stderr.strip()}", token)

        # 3. Annotated tag
        if tag_clean:
            r_chk_tag = _git(["rev-parse", "-q", "--verify", f"refs/tags/{tag_clean}"], timeout=5.0)
            if r_chk_tag.returncode == 0:
                logs.append(f"Tag '{tag_clean}' already exists locally (reusing).")
            else:
                t_msg = (tag_message or "").strip() or tag_clean
                u_name, u_email = _git_identity()
                r_tag = _git(["-c", f"user.name={u_name}", "-c", f"user.email={u_email}", "tag", "-a", tag_clean, "-m", t_msg], timeout=10.0)
                if r_tag.returncode != 0:
                    return _sanitize_gh(f"git tag failed: {r_tag.stderr.strip()}", token)
                logs.append(f"Created tag '{tag_clean}'.")

        # 4. Fast-forward push to remote (never --force)
        if push:
            refs = [f"refs/heads/{target_branch}"]
            if tag_clean:
                refs.append(f"refs/tags/{tag_clean}")
            r_push = _git(["push", remote_clean] + refs, timeout=60.0)
            push_out = _sanitize_gh((r_push.stderr or r_push.stdout or "").strip(), token)
            if r_push.returncode != 0:
                return f"git push failed (rc={r_push.returncode}):\n{push_out}"
            logs.append(f"Pushed {', '.join(refs)} to {remote_clean}:\n{push_out}")

        _audit(
            "github_repo_publish",
            f"repo={owner}/{name}, branch={target_branch}, tag={tag_clean or '-'}, push={push}, files={len(clean_files)}",
        )
        return "\n".join(logs)
    except Exception as e:
        return _sanitize_gh(f"Publish error: {e}", token)



# =====================================================================
# Large File Streaming, Signed HTTP Transfer & Server-side URL Fetch
# =====================================================================

_TRANSFER_SECRET_FILE = TASKS_DIR / ".transfer_secret"
_TRANSFER_SECRET_LOCK = threading.Lock()


def _get_transfer_secret() -> bytes:
    with _TRANSFER_SECRET_LOCK:
        if _TRANSFER_SECRET_FILE.exists():
            raw = _TRANSFER_SECRET_FILE.read_bytes().strip()
            if len(raw) >= 32:
                return raw
        _TRANSFER_SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        _TRANSFER_SECRET_FILE.write_bytes(key)
        try:
            os.chmod(_TRANSFER_SECRET_FILE, 0o600)
        except Exception:
            pass
        return key


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign_transfer_token(payload: Dict[str, Any]) -> str:
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(_get_transfer_secret(), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64url_encode(sig)}"


def _verify_transfer_token(token: str, expected_mode: Optional[str] = None) -> Dict[str, Any]:
    if not token or "." not in token:
        raise ValueError("Invalid transfer token format")
    body, sig = token.split(".", 1)
    expected_sig = _b64url_encode(
        hmac.new(_get_transfer_secret(), body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Invalid transfer token signature")
    payload = json.loads(_b64url_decode(body).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Transfer token expired")
    if expected_mode and payload.get("mode") != expected_mode:
        raise ValueError(f"Token mode mismatch: expected {expected_mode}")
    return payload


def _stream_sha256(fp: Path) -> str:
    h = hashlib.sha256()
    with fp.open("rb") as f:
        while True:
            buf = f.read(8 * 1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _staging_file(nonce: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{16,64}", nonce):
        raise ValueError("Invalid staging nonce")
    TMP_STAGING_DIR.mkdir(parents=True, exist_ok=True)
    return TMP_STAGING_DIR / f"{nonce}.part"


def _cleanup_expired_staging(max_age_sec: int = 7200) -> None:
    try:
        if not TMP_STAGING_DIR.exists():
            return
        cutoff = time.time() - max_age_sec
        for item in TMP_STAGING_DIR.iterdir():
            if item.is_file() and item.stat().st_mtime < cutoff:
                item.unlink(missing_ok=True)
    except Exception:
        pass


def _rel_ws(p: Path) -> str:
    return "." if p == WORKSPACE_DIR else p.relative_to(WORKSPACE_DIR).as_posix()


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_file_stat(rel_path: str, compute_hash: bool = True) -> str:
    """
    O(1) 内存获取 /workspace 内文件元数据：精确字节数、修改时间、MIME、流式 SHA-256 及分片传输建议（禁止读取密钥目录）。
    """
    try:
        fp = _safe_workspace_path(rel_path, allow_protected=True, allow_sensitive=False)
        if not fp.exists():
            return f"Not found: {rel_path}"
        if fp.is_dir():
            return f"Directory: {_rel_ws(fp)} (use workspace_list)"
        st = fp.stat()
        mime, _ = mimetypes.guess_type(fp.name)
        info: Dict[str, Any] = {
            "path": _rel_ws(fp),
            "size_bytes": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "mime_type": mime or "application/octet-stream",
            "recommended_chunk_bytes": DEFAULT_INBAND_CHUNK_BYTES,
            "max_inband_chunk_bytes": MAX_INBAND_CHUNK_BYTES,
            "estimated_inband_chunks": max(1, (st.st_size + DEFAULT_INBAND_CHUNK_BYTES - 1) // DEFAULT_INBAND_CHUNK_BYTES),
        }
        if compute_hash:
            info["sha256"] = _stream_sha256(fp)
        _audit("workspace_file_stat", f"path={_rel_ws(fp)}, size={st.st_size}")
        return json.dumps(info, ensure_ascii=False, indent=2)
    except Exception as e:
        return f"Stat error: {e}"


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_read_chunk(
    rel_path: str,
    offset: int = 0,
    length: int = DEFAULT_INBAND_CHUNK_BYTES,
    encoding: str = "base64",
) -> str:
    """
    流式分片读取 /workspace 任意文件（支持二进制/大文本，恒定低内存，单次上限 512KB；禁止读取密钥目录）。
    """
    try:
        fp = _safe_workspace_path(rel_path, allow_protected=True, allow_sensitive=False)
        if not fp.is_file():
            return f"File not found: {rel_path}"
        if offset < 0:
            return "Error: offset must be >= 0"
        req_len = max(1, min(int(length), MAX_INBAND_CHUNK_BYTES))
        total = fp.stat().st_size
        if offset >= total:
            return json.dumps(
                {
                    "path": _rel_ws(fp),
                    "offset": offset,
                    "bytes_read": 0,
                    "next_offset": total,
                    "total_size": total,
                    "eof": True,
                    "encoding": encoding,
                    "data": "",
                },
                ensure_ascii=False,
            )

        with fp.open("rb") as f:
            f.seek(offset)
            raw = f.read(req_len)

        enc = encoding.lower().strip()
        if enc == "utf-8":
            trim = 0
            while trim < 4 and len(raw) - trim > 0:
                try:
                    text_data = raw[: len(raw) - trim].decode("utf-8")
                    break
                except UnicodeDecodeError:
                    trim += 1
            else:
                text_data = raw.decode("utf-8", errors="replace")
                trim = 0
            used = raw[: len(raw) - trim] if trim else raw
            next_off = offset + len(used)
            payload = {
                "path": _rel_ws(fp),
                "offset": offset,
                "bytes_read": len(used),
                "next_offset": next_off,
                "total_size": total,
                "eof": next_off >= total,
                "encoding": "utf-8",
                "chunk_sha256": hashlib.sha256(used).hexdigest(),
                "data": text_data,
            }
        elif enc == "base64":
            next_off = offset + len(raw)
            payload = {
                "path": _rel_ws(fp),
                "offset": offset,
                "bytes_read": len(raw),
                "next_offset": next_off,
                "total_size": total,
                "eof": next_off >= total,
                "encoding": "base64",
                "chunk_sha256": hashlib.sha256(raw).hexdigest(),
                "data": base64.b64encode(raw).decode("ascii"),
            }
        else:
            return "Error: encoding must be 'base64' or 'utf-8'"

        _audit("workspace_read_chunk", f"path={_rel_ws(fp)}, offset={offset}, bytes={payload['bytes_read']}")
        return json.dumps(payload, ensure_ascii=False)
    except Exception as e:
        return f"Read chunk error: {e}"


@mcp.tool()
def workspace_write_chunk(
    rel_path: str,
    data: str,
    offset: int = 0,
    encoding: str = "base64",
    mode: str = "write",
    expected_chunk_sha256: str = "",
) -> str:
    """
    流式分片写入 /workspace 文件（支持任意二进制/大文本、断点续传、SHA256校验；禁止修改受保护与密钥文件）。
    mode: "create" | "append" | "write"
    """
    try:
        fp = _safe_workspace_path(rel_path, allow_protected=False, allow_sensitive=False)
        if fp == WORKSPACE_DIR:
            return "Error: invalid file path"
        enc = encoding.lower().strip()
        if enc == "base64":
            raw = base64.b64decode(data, validate=True)
        elif enc == "utf-8":
            raw = data.encode("utf-8")
        else:
            return "Error: encoding must be 'base64' or 'utf-8'"

        if len(raw) > MAX_INBAND_CHUNK_BYTES * 2:
            return f"Error: single chunk exceeds {MAX_INBAND_CHUNK_BYTES * 2} bytes; split into smaller chunks."

        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_chunk_sha256 and actual_sha.lower() != expected_chunk_sha256.strip().lower():
            return f"Error: chunk sha256 mismatch (expected={expected_chunk_sha256}, actual={actual_sha})"

        fp.parent.mkdir(parents=True, exist_ok=True)
        m = mode.lower().strip()
        if m == "create":
            with fp.open("wb") as f:
                f.write(raw)
            written_offset = 0
        elif m == "append":
            with fp.open("ab") as f:
                written_offset = f.tell()
                f.write(raw)
        elif m == "write":
            if offset < 0:
                return "Error: offset must be >= 0"
            file_mode = "r+b" if fp.exists() else "w+b"
            with fp.open(file_mode) as f:
                f.seek(offset)
                f.write(raw)
            written_offset = offset
        else:
            return "Error: mode must be 'create', 'append', or 'write'"

        new_size = fp.stat().st_size
        _audit("workspace_write_chunk", f"path={_rel_ws(fp)}, mode={m}, offset={written_offset}, bytes={len(raw)}")
        return json.dumps(
            {
                "ok": True,
                "path": _rel_ws(fp),
                "mode": m,
                "offset": written_offset,
                "bytes_written": len(raw),
                "new_size": new_size,
                "chunk_sha256": actual_sha,
            },
            ensure_ascii=False,
        )
    except Exception as e:
        return f"Write chunk error: {e}"


@mcp.tool()
def workspace_create_transfer_url(
    rel_path: str,
    mode: str = "download",
    ttl_seconds: int = 900,
    overwrite: bool = False,
    max_bytes: int = 0,
) -> str:
    """
    生成带外高速 HTTP 流式传输签名链接（0 Token 消耗，支持 Range 断点续传与 >100MB 分片上传）：
    - mode="download": GET /transfer/download?token=...
    - mode="upload": PUT /transfer/upload?token=...（<=95MB）或 PUT /transfer/upload_chunk + POST /transfer/commit（>100MB）
    """
    try:
        m = mode.lower().strip()
        if m not in ("download", "upload"):
            return "Error: mode must be 'download' or 'upload'"
        allow_prot = (m == "download")
        fp = _safe_workspace_path(rel_path, allow_protected=allow_prot, allow_sensitive=False)
        if fp == WORKSPACE_DIR:
            return "Error: invalid file path"
        if m == "download" and not fp.is_file():
            return f"File not found: {rel_path}"
        if m == "upload" and fp.exists() and not overwrite:
            return f"Error: '{_rel_ws(fp)}' already exists. Set overwrite=True to replace."

        ttl = max(60, min(int(ttl_seconds), 3600))
        nonce = secrets.token_hex(16)
        payload = {
            "path": _rel_ws(fp),
            "mode": m,
            "exp": int(time.time()) + ttl,
            "nonce": nonce,
            "overwrite": bool(overwrite),
            "max_bytes": max(0, int(max_bytes)),
        }
        token = _sign_transfer_token(payload)
        q = urllib.parse.urlencode({"token": token})
        _cleanup_expired_staging()
        _audit("workspace_create_transfer_url", f"path={_rel_ws(fp)}, mode={m}, ttl={ttl}")

        if m == "download":
            res = {
                "mode": "download",
                "path": _rel_ws(fp),
                "size_bytes": fp.stat().st_size,
                "expires_in_seconds": ttl,
                "supports_range": True,
                "public_url": f"{PUBLIC_BASE_URL}/transfer/download?{q}",
                "local_url": f"{LOCAL_BASE_URL}/transfer/download?{q}",
            }
        else:
            res = {
                "mode": "upload",
                "path": _rel_ws(fp),
                "overwrite": bool(overwrite),
                "max_bytes": payload["max_bytes"],
                "expires_in_seconds": ttl,
                "single_put_url": f"{PUBLIC_BASE_URL}/transfer/upload?{q}",
                "local_single_put_url": f"{LOCAL_BASE_URL}/transfer/upload?{q}",
                "chunk_put_url_template": f"{PUBLIC_BASE_URL}/transfer/upload_chunk?{q}&offset={{offset}}",
                "commit_post_url": f"{PUBLIC_BASE_URL}/transfer/commit?{q}",
                "local_chunk_put_url_template": f"{LOCAL_BASE_URL}/transfer/upload_chunk?{q}&offset={{offset}}",
                "local_commit_post_url": f"{LOCAL_BASE_URL}/transfer/commit?{q}",
                "note": "Via Cloudflare Tunnel keep each upload_chunk <= 90MB, then POST commit_post_url (optional &expected_sha256=...).",
            }
        return json.dumps(res, ensure_ascii=False, indent=2)
    except Exception as e:
        return f"Create transfer url error: {e}"


@mcp.tool()
def workspace_fetch_url(
    url: str,
    rel_path: str,
    overwrite: bool = False,
    resume: bool = True,
    expected_sha256: str = "",
    use_proxy: bool = True,
    timeout_sec: int = 300,
) -> str:
    """
    直接在 NAS 服务端流式拉取远程大文件到 /workspace（支持 HTTP Range 断点续传、.part 原子落盘、SHA256 校验与可选代理）。
    """
    try:
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return "Error: only http/https URLs are supported"
        fp = _safe_workspace_path(rel_path, allow_protected=False, allow_sensitive=False)
        if fp == WORKSPACE_DIR:
            return "Error: invalid target rel_path"
        if fp.exists() and not overwrite:
            return f"Error: '{_rel_ws(fp)}' already exists. Set overwrite=True to replace."

        fp.parent.mkdir(parents=True, exist_ok=True)
        part = fp.with_name(fp.name + ".part")
        existing_size = part.stat().st_size if (resume and part.exists()) else 0
        if not resume and part.exists():
            part.unlink()

        headers: Dict[str, str] = {"User-Agent": "fnos-t440p-ops/1.0"}
        if existing_size > 0:
            headers["Range"] = f"bytes={existing_size}-"

        proxy = _proxy_url() if use_proxy else None
        timeout = httpx.Timeout(timeout_sec, connect=20.0)
        resumed = False
        with httpx.Client(proxy=proxy, timeout=timeout, follow_redirects=True) as client:
            with client.stream("GET", url.strip(), headers=headers) as resp:
                if existing_size > 0 and resp.status_code == 206:
                    resumed = True
                    open_mode = "ab"
                elif resp.status_code in (200, 206):
                    existing_size = 0
                    open_mode = "wb"
                else:
                    return f"HTTP error {resp.status_code}: {resp.reason_phrase}"

                with part.open(open_mode) as out_f:
                    for chunk in resp.iter_bytes(chunk_size=STREAM_IO_BYTES):
                        if chunk:
                            out_f.write(chunk)

        sha = _stream_sha256(part)
        exp = expected_sha256.strip().lower()
        if exp and sha != exp:
            return f"Error: SHA256 mismatch on downloaded .part (expected={exp}, actual={sha}); kept .part for inspection."

        final_size = part.stat().st_size
        os.replace(part, fp)
        _audit("workspace_fetch_url", f"url={parsed.netloc}{parsed.path}, path={_rel_ws(fp)}, size={final_size}")
        return json.dumps(
            {
                "ok": True,
                "path": _rel_ws(fp),
                "size_bytes": final_size,
                "resumed_from": existing_size if resumed else 0,
                "sha256": sha,
            },
            ensure_ascii=False,
            indent=2,
        )
    except Exception as e:
        return f"Fetch error: {e}"


@mcp.custom_route("/transfer/download", methods=["GET", "HEAD"])
async def http_transfer_download(request: Request) -> Response:
    token = request.query_params.get("token", "")
    try:
        payload = _verify_transfer_token(token, expected_mode="download")
        fp = _safe_workspace_path(payload["path"], allow_protected=True, allow_sensitive=False)
        if not fp.is_file():
            return JSONResponse({"error": "File not found"}, status_code=404)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=403)

    file_size = fp.stat().st_size
    mime, _ = mimetypes.guess_type(fp.name)
    content_type = mime or "application/octet-stream"
    disp_name = urllib.parse.quote(fp.name)
    headers = {
        "Accept-Ranges": "bytes",
        "Content-Disposition": f"attachment; filename*=UTF-8''{disp_name}",
        "Cache-Control": "no-store",
    }

    range_hdr = request.headers.get("range", "")
    start = 0
    end = file_size - 1 if file_size > 0 else 0
    status_code = 200

    if range_hdr and file_size > 0:
        m = re.match(r"^bytes=(\d*)-(\d*)$", range_hdr.strip())
        if not m:
            return Response(status_code=416, headers={"Content-Range": f"bytes */{file_size}"})
        s_str, e_str = m.groups()
        if s_str == "" and e_str == "":
            return Response(status_code=416, headers={"Content-Range": f"bytes */{file_size}"})
        if s_str == "":
            suffix_len = int(e_str)
            start = max(0, file_size - suffix_len)
            end = file_size - 1
        else:
            start = int(s_str)
            end = int(e_str) if e_str else file_size - 1
        if start >= file_size or end < start:
            return Response(status_code=416, headers={"Content-Range": f"bytes */{file_size}"})
        end = min(end, file_size - 1)
        status_code = 206
        headers["Content-Range"] = f"bytes {start}-{end}/{file_size}"

    content_len = (end - start + 1) if file_size > 0 else 0
    headers["Content-Length"] = str(content_len)

    if request.method == "HEAD":
        return Response(status_code=status_code, headers=headers, media_type=content_type)

    async def _file_iter():
        remaining = content_len
        with fp.open("rb") as f:
            f.seek(start)
            while remaining > 0:
                chunk = f.read(min(STREAM_IO_BYTES, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    _audit("http_transfer_download", f"path={payload['path']}, range={start}-{end}/{file_size}")
    return StreamingResponse(_file_iter(), status_code=status_code, headers=headers, media_type=content_type)


@mcp.custom_route("/transfer/upload", methods=["PUT", "POST"])
async def http_transfer_upload(request: Request) -> JSONResponse:
    token = request.query_params.get("token", "")
    try:
        payload = _verify_transfer_token(token, expected_mode="upload")
        fp = _safe_workspace_path(payload["path"], allow_protected=False, allow_sensitive=False)
        if fp.exists() and not payload.get("overwrite"):
            return JSONResponse({"error": "Destination exists and overwrite=False"}, status_code=409)
        part = _staging_file(payload["nonce"])
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=403)

    max_bytes = int(payload.get("max_bytes", 0))
    written = 0
    h = hashlib.sha256()
    try:
        with part.open("wb") as f:
            async for chunk in request.stream():
                if not chunk:
                    continue
                written += len(chunk)
                if max_bytes > 0 and written > max_bytes:
                    raise ValueError(f"Upload exceeded max_bytes ({max_bytes})")
                h.update(chunk)
                f.write(chunk)
        fp.parent.mkdir(parents=True, exist_ok=True)
        os.replace(part, fp)
        sha = h.hexdigest()
        _audit("http_transfer_upload", f"path={payload['path']}, bytes={written}, sha256={sha}")
        return JSONResponse({"ok": True, "path": payload["path"], "size_bytes": written, "sha256": sha})
    except Exception as e:
        part.unlink(missing_ok=True)
        return JSONResponse({"error": str(e)}, status_code=400)


@mcp.custom_route("/transfer/upload_chunk", methods=["PUT", "POST"])
async def http_transfer_upload_chunk(request: Request) -> JSONResponse:
    token = request.query_params.get("token", "")
    try:
        payload = _verify_transfer_token(token, expected_mode="upload")
        _ = _safe_workspace_path(payload["path"], allow_protected=False, allow_sensitive=False)
        part = _staging_file(payload["nonce"])
        offset = int(request.query_params.get("offset", "0"))
        if offset < 0:
            raise ValueError("offset must be >= 0")
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=403)

    max_bytes = int(payload.get("max_bytes", 0))
    chunk_len = 0
    h = hashlib.sha256()
    try:
        file_mode = "r+b" if part.exists() else "w+b"
        with part.open(file_mode) as f:
            f.seek(offset)
            async for data in request.stream():
                if not data:
                    continue
                chunk_len += len(data)
                if max_bytes > 0 and (offset + chunk_len) > max_bytes:
                    raise ValueError(f"Upload exceeded max_bytes ({max_bytes})")
                h.update(data)
                f.write(data)
        total_now = part.stat().st_size
        _audit("http_transfer_upload_chunk", f"path={payload['path']}, offset={offset}, bytes={chunk_len}")
        return JSONResponse(
            {
                "ok": True,
                "offset": offset,
                "bytes_written": chunk_len,
                "next_offset": offset + chunk_len,
                "staged_size": total_now,
                "chunk_sha256": h.hexdigest(),
            }
        )
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=400)


@mcp.custom_route("/transfer/commit", methods=["POST"])
async def http_transfer_commit(request: Request) -> JSONResponse:
    token = request.query_params.get("token", "")
    expected_sha = request.query_params.get("expected_sha256", "").strip().lower()
    try:
        payload = _verify_transfer_token(token, expected_mode="upload")
        fp = _safe_workspace_path(payload["path"], allow_protected=False, allow_sensitive=False)
        if fp.exists() and not payload.get("overwrite"):
            return JSONResponse({"error": "Destination exists and overwrite=False"}, status_code=409)
        part = _staging_file(payload["nonce"])
        if not part.is_file():
            return JSONResponse({"error": "No staged upload found for this token"}, status_code=404)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=403)

    try:
        sha = _stream_sha256(part)
        if expected_sha and sha != expected_sha:
            return JSONResponse(
                {"error": f"SHA256 mismatch (expected={expected_sha}, actual={sha})"},
                status_code=422,
            )
        size = part.stat().st_size
        fp.parent.mkdir(parents=True, exist_ok=True)
        os.replace(part, fp)
        _audit("http_transfer_commit", f"path={payload['path']}, size={size}, sha256={sha}")
        return JSONResponse({"ok": True, "path": payload["path"], "size_bytes": size, "sha256": sha})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)




@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_image_view(rel_path: str, max_side: int = 1280) -> Any:
    """
    直接以多模态 ImageContent 预览 /workspace 内的图片文件（PNG/JPG/WEBP 等），自动控制分辨率以节省传输体积。
    """
    try:
        fp = _safe_workspace_path(rel_path, allow_protected=True, allow_sensitive=False)
        if not fp.is_file():
            return f"File not found: {rel_path}"
        ext = fp.suffix.lower().lstrip(".")
        if ext in ("jpg", "jpeg") and fp.stat().st_size <= 1024 * 1024:
            _audit("workspace_image_view", f"path={_rel_ws(fp)}, direct=true")
            return [f"Image: {_rel_ws(fp)} ({fp.stat().st_size} bytes)", Image(data=fp.read_bytes(), format="jpeg")]
        if ext == "png" and fp.stat().st_size <= 1024 * 1024:
            _audit("workspace_image_view", f"path={_rel_ws(fp)}, direct=true")
            return [f"Image: {_rel_ws(fp)} ({fp.stat().st_size} bytes)", Image(data=fp.read_bytes(), format="png")]
        side = max(256, min(int(max_side), 2048))
        proc = subprocess.run(
            [
                "ffmpeg", "-v", "error", "-y", "-i", str(fp),
                "-vf", f"scale='min({side},iw)':'min({side},ih)':force_original_aspect_ratio=decrease",
                "-q:v", "4", "-f", "image2", "-vcodec", "mjpeg", "pipe:1",
            ],
            capture_output=True,
            timeout=30,
        )
        if proc.returncode != 0 or not proc.stdout:
            return f"Image decode error: {proc.stderr.decode('utf-8', errors='replace')[:400]}"
        _audit("workspace_image_view", f"path={_rel_ws(fp)}, jpeg_bytes={len(proc.stdout)}")
        return [
            f"Image: {_rel_ws(fp)} (orig={fp.stat().st_size} bytes, preview_jpeg={len(proc.stdout)} bytes)",
            Image(data=proc.stdout, format="jpeg"),
        ]
    except Exception as e:
        return f"Image view error: {e}"


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def workspace_video_inspect(
    rel_path: str,
    num_frames: int = 6,
    tile_width: int = 480,
) -> Any:
    """
    专为调试视频生成（如 Colab MiniMax）设计：一次调用同时返回视频详细元数据（时长/分辨率/FPS/编码/音频）与均匀抽帧网格拼图（ImageContent），无需下载整段大视频即可直观看画面质量与连贯性。
    """
    try:
        fp = _safe_workspace_path(rel_path, allow_protected=True, allow_sensitive=False)
        if not fp.is_file():
            return f"File not found: {rel_path}"

        probe = subprocess.run(
            [
                "ffprobe", "-v", "error", "-print_format", "json",
                "-show_format", "-show_streams", str(fp),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if probe.returncode != 0:
            return f"ffprobe error: {probe.stderr[:500]}"
        meta = json.loads(probe.stdout or "{}")
        fmt = meta.get("format", {})
        streams = meta.get("streams", [])
        v_stream = next((s for s in streams if s.get("codec_type") == "video"), None)
        a_stream = next((s for s in streams if s.get("codec_type") == "audio"), None)
        if not v_stream:
            return f"No video stream found in {_rel_ws(fp)}"

        duration = float(fmt.get("duration") or v_stream.get("duration") or 0.0)
        n_frames = max(1, min(int(num_frames), 12))
        w = max(240, min(int(tile_width), 720))
        cols = 3 if n_frames >= 3 else n_frames
        rows = (n_frames + cols - 1) // cols

        if duration > 0.2:
            fps_val = max(0.05, n_frames / duration)
            vf = f"fps={fps_val:.4f},scale={w}:-2,tile={cols}x{rows}"
        else:
            vf = f"scale={w}:-2,tile={cols}x{rows}"

        ff = subprocess.run(
            [
                "ffmpeg", "-v", "error", "-y", "-i", str(fp),
                "-frames:v", "1", "-vf", vf,
                "-q:v", "4", "-f", "image2", "-vcodec", "mjpeg", "pipe:1",
            ],
            capture_output=True,
            timeout=60,
        )
        if ff.returncode != 0 or not ff.stdout:
            return f"ffmpeg contact sheet error: {ff.stderr.decode('utf-8', errors='replace')[:500]}"

        summary = {
            "path": _rel_ws(fp),
            "size_bytes": fp.stat().st_size,
            "duration_sec": round(duration, 2),
            "video": {
                "codec": v_stream.get("codec_name"),
                "width": v_stream.get("width"),
                "height": v_stream.get("height"),
                "fps": v_stream.get("r_frame_rate"),
                "bit_rate": v_stream.get("bit_rate") or fmt.get("bit_rate"),
            },
            "audio": (
                {
                    "codec": a_stream.get("codec_name"),
                    "sample_rate": a_stream.get("sample_rate"),
                    "channels": a_stream.get("channels"),
                }
                if a_stream
                else None
            ),
            "contact_sheet": f"{cols}x{rows} ({n_frames} frames, jpeg={len(ff.stdout)} bytes)",
        }
        _audit("workspace_video_inspect", f"path={_rel_ws(fp)}, duration={summary['duration_sec']}s, frames={n_frames}")
        return [
            json.dumps(summary, ensure_ascii=False, indent=2),
            Image(data=ff.stdout, format="jpeg"),
        ]
    except Exception as e:
        return f"Video inspect error: {e}"


def _post_blender_worker(endpoint: str, payload: Dict[str, Any], timeout_sec: float = 240.0) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    url = f"{BLENDER_WORKER_URL}{endpoint}"
    try:
        r = httpx.post(url, json=payload, timeout=timeout_sec)
        try:
            data = r.json()
        except Exception:
            data = {"ok": False, "error": r.text[:1000]}
        if r.status_code >= 400 and not data.get("error"):
            data["error"] = f"HTTP {r.status_code}: {r.text[:500]}"
        return data, None
    except httpx.ConnectError:
        return None, (
            f"Blender Sidecar worker unreachable at {BLENDER_WORKER_URL}. "
            "Start it via: docker compose --env-file ../.env up -d blender-worker"
        )
    except Exception as e:
        return None, f"Blender worker request error: {e}"


@mcp.tool()
def blender_run(
    code: str = "",
    script_path: str = "",
    blend_file: str = "",
    save_blend: str = "",
    clean_scene: bool = True,
    timeout_sec: int = 180,
) -> str:
    """
    在独立 Blender Sidecar 容器中无头运行 bpy 建模脚本。支持直接传入 code 字符串或工作区 script_path；可选打开已有 blend_file 并保存至 save_blend（覆盖前自动生成 .mcp_checkpoints 快照），返回场景网格统计与执行日志。
    """
    if not code.strip() and not script_path.strip():
        return "Error: either 'code' or 'script_path' must be provided."

    temp_script_fp: Optional[Path] = None
    try:
        if script_path.strip():
            sp = _safe_workspace_path(script_path.strip(), allow_protected=False, allow_sensitive=False)
            if not sp.is_file():
                return f"Script not found: {script_path}"
            script_rel = _rel_ws(sp)
        else:
            TASKS_DIR.mkdir(parents=True, exist_ok=True)
            temp_script_fp = TASKS_DIR / f"blender_job_{uuid.uuid4().hex[:8]}.py"
            temp_script_fp.write_text(code, encoding="utf-8")
            script_rel = _rel_ws(temp_script_fp)

        blend_rel = ""
        if blend_file.strip():
            bp = _safe_workspace_path(blend_file.strip(), allow_protected=False, allow_sensitive=False)
            if not bp.is_file():
                return f"Blend file not found: {blend_file}"
            blend_rel = _rel_ws(bp)

        save_rel = ""
        if save_blend.strip():
            svp = _safe_workspace_path(save_blend.strip(), allow_protected=False, allow_sensitive=False)
            if svp.exists():
                _save_checkpoint(svp, "blender_run")
            save_rel = _rel_ws(svp)

        t = max(10, min(int(timeout_sec), 600))
        data, err = _post_blender_worker(
            "/run",
            {
                "script_rel_path": script_rel,
                "blend_rel_path": blend_rel,
                "save_blend_rel_path": save_rel,
                "clean_scene": bool(clean_scene),
                "timeout_sec": t,
            },
            timeout_sec=float(t + 15),
        )
        if err:
            return err
        assert data is not None
        _audit("blender_run", f"script={script_rel}, ok={data.get('ok')}, save={save_rel}")
        out = {
            "ok": data.get("ok", False),
            "meta": data.get("meta", {}),
            "stdout": _redact_secrets((data.get("stdout") or "")[-2500:]),
            "stderr": _redact_secrets((data.get("stderr") or "")[-1500:]),
        }
        if data.get("error"):
            out["error"] = _redact_secrets(str(data["error"]))
        return json.dumps(out, ensure_ascii=False, indent=2)
    except Exception as e:
        return f"blender_run error: {e}"
    finally:
        if temp_script_fp and temp_script_fp.exists():
            temp_script_fp.unlink(missing_ok=True)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def blender_preview(
    model_path: str,
    views: str = "quad",
    engine: str = "WORKBENCH",
    device: str = "AUTO",
    samples: int = 16,
    width: int = 640,
    height: int = 480,
    output_path: str = "",
    frames: int = 24,
    fps: int = 12,
    timeout_sec: int = 240,
) -> Any:
    """
    一键渲染 3D 模型（.blend/.glb/.gltf/.obj/.fbx/.stl）预览图并内联返回 ImageContent 供视觉自检。views 支持 quad（四视图拼图）/front/side/top/persp/turntable（360度转台视频）；engine 支持 WORKBENCH 或 CYCLES（device="AUTO" 自动优先使用 OPTIX/CUDA GPU）。
    """
    try:
        mp = _safe_workspace_path(model_path.strip(), allow_protected=True, allow_sensitive=False)
        if not mp.is_file():
            return f"Model file not found: {model_path}"
        out_rel = ""
        if output_path.strip():
            op = _safe_workspace_path(output_path.strip(), allow_protected=False, allow_sensitive=False)
            out_rel = _rel_ws(op)

        t = max(15, min(int(timeout_sec), 600))
        data, err = _post_blender_worker(
            "/preview",
            {
                "model_rel_path": _rel_ws(mp),
                "views": views,
                "engine": engine,
                "device": device,
                "samples": samples,
                "width": width,
                "height": height,
                "frames": frames,
                "fps": fps,
                "output_rel_path": out_rel,
                "timeout_sec": t,
            },
            timeout_sec=float(t + 15),
        )
        if err:
            return err
        assert data is not None
        if not data.get("ok") or not data.get("image_base64"):
            return f"blender_preview failed: {data.get('error', 'unknown error')}"

        img_bytes = base64.b64decode(data["image_base64"])
        meta = data.get("meta", {})
        _audit("blender_preview", f"model={_rel_ws(mp)}, views={views}, engine={engine}")
        return [
            json.dumps({"ok": True, "model": _rel_ws(mp), "meta": meta}, ensure_ascii=False, indent=2),
            Image(data=img_bytes, format="jpeg"),
        ]
    except Exception as e:
        return f"blender_preview error: {e}"


@mcp.tool()
def blender_export(
    blend_file: str,
    output_path: str,
    fmt: str = "GLB",
    apply_modifiers: bool = True,
    timeout_sec: int = 180,
) -> str:
    """
    将 .blend 场景导出为通用 3D 格式（GLB/GLTF/FBX/OBJ/STL），适配 Godot/Unity/Web Three.js 或 3D 打印；返回文件体积与网格统计，大文件可配合 create_transfer_url 下载。
    """
    try:
        bp = _safe_workspace_path(blend_file.strip(), allow_protected=False, allow_sensitive=False)
        if not bp.is_file():
            return f"Blend file not found: {blend_file}"
        op = _safe_workspace_path(output_path.strip(), allow_protected=False, allow_sensitive=False)
        if op.exists():
            _save_checkpoint(op, "blender_export")

        t = max(15, min(int(timeout_sec), 600))
        data, err = _post_blender_worker(
            "/export",
            {
                "blend_rel_path": _rel_ws(bp),
                "output_rel_path": _rel_ws(op),
                "format": fmt,
                "apply_modifiers": bool(apply_modifiers),
                "timeout_sec": t,
            },
            timeout_sec=float(t + 15),
        )
        if err:
            return err
        assert data is not None
        _audit("blender_export", f"src={_rel_ws(bp)}, dst={_rel_ws(op)}, fmt={fmt}, ok={data.get('ok')}")
        return json.dumps(data, ensure_ascii=False, indent=2)
    except Exception as e:
        return f"blender_export error: {e}"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
