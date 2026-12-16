import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from docx import Document as DocxDocument
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from openpyxl import load_workbook
from pypdf import PdfReader
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

KNOWLEDGE_DIR = Path(os.environ.get("KNOWLEDGE_DIR", "/knowledge")).resolve()
AUDIT_LOG = Path(os.environ.get("AUDIT_LOG", "/data/kb_audit.log"))
MAX_AUDIT_BYTES = 2 * 1024 * 1024
IGNORE_DIRS = {".git", ".obsidian", ".trash", "__pycache__", ".DS_Store", ".kb_tmp"}
SKIP_BINARY_GLOBS = [
    "*.7z", "*.zip", "*.rar", "*.tar", "*.gz", "*.xz", "*.iso", "*.img",
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.bmp", "*.ico", "*.svg",
    "*.mp4", "*.mkv", "*.avi", "*.mov", "*.mp3", "*.flac", "*.wav", "*.aac",
    "*.db", "*.sqlite", "*.sqlite3", "*.exe", "*.dll", "*.so", "*.pyc", "*.woff*", "*.ttf",
]
TMP_STAGING_DIR = KNOWLEDGE_DIR / ".kb_tmp"
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "https://rag.example.com")
LOCAL_BASE_URL = os.environ.get("LOCAL_BASE_URL", "http://127.0.0.1:8766")
MAX_INBAND_CHUNK_BYTES = 512 * 1024
DEFAULT_INBAND_CHUNK_BYTES = 16 * 1024
STREAM_IO_BYTES = 64 * 1024
OFFICE_EXTS = {".pdf", ".docx", ".xlsx"}
TEXT_LIKE_EXTS = {
    ".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".csv", ".tsv",
    ".py", ".js", ".ts", ".sh", ".sql", ".html", ".xml", ".ini", ".conf", ".log",
}

_AUDIT_LOCK = threading.Lock()
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)

KB_INSTRUCTIONS = (
    "Token-saving rules: "
    "1) Start with kb_list(depth=1) or subpath; avoid deep root scans. "
    "2) For >10KB files, call kb_outline first then kb_read by line/page range. "
    "3) Use kb_read_batch for 2+ files. "
    "4) Pass subpath to kb_search; use kb_create_transfer_url for large/binary files."
)

mcp = FastMCP(
    "PrivateKnowledge",
    instructions=KB_INSTRUCTIONS,
    host="0.0.0.0",
    port=8000,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
    ),
)


@mcp.custom_route("/", methods=["GET", "HEAD"])
async def root_health(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "PrivateKnowledge"})


def _audit(action: str, detail: str) -> None:
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with _AUDIT_LOCK:
            if AUDIT_LOG.exists() and AUDIT_LOG.stat().st_size > MAX_AUDIT_BYTES:
                bak = AUDIT_LOG.with_suffix(".log.1")
                if bak.exists():
                    bak.unlink()
                AUDIT_LOG.rename(bak)
            with AUDIT_LOG.open("a", encoding="utf-8") as f:
                f.write(f"[{ts}] {action}: {detail}\n")
    except Exception:
        pass


def _safe_path(rel_path: str) -> Path:
    clean = (rel_path or ".").strip()
    target = KNOWLEDGE_DIR if clean in ("", ".") else (KNOWLEDGE_DIR / clean.lstrip("/")).resolve()
    if target != KNOWLEDGE_DIR and KNOWLEDGE_DIR not in target.parents:
        raise ValueError("Access denied: path escapes /knowledge")
    return target


def _rel(p: Path) -> str:
    return "." if p == KNOWLEDGE_DIR else p.relative_to(KNOWLEDGE_DIR).as_posix()


def _human_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}GB"


_PARSE_CACHE_LOCK = threading.Lock()
_PARSE_CACHE: "OrderedDict[Tuple[str, int, int, str], Any]" = OrderedDict()
_PARSE_CACHE_MAX = 24
MAX_SEARCH_OFFICE_BYTES = 25 * 1024 * 1024


def _cached_extract(fp: Path, kind: str, fn) -> Any:
    st = fp.stat()
    key = (str(fp), st.st_mtime_ns, st.st_size, kind)
    with _PARSE_CACHE_LOCK:
        val = _PARSE_CACHE.get(key)
        if val is not None:
            _PARSE_CACHE.move_to_end(key)
            return val
    res = fn(fp)
    with _PARSE_CACHE_LOCK:
        _PARSE_CACHE[key] = res
        _PARSE_CACHE.move_to_end(key)
        while len(_PARSE_CACHE) > _PARSE_CACHE_MAX:
            _PARSE_CACHE.popitem(last=False)
    return res


def _extract_docx_lines(path: Path) -> List[str]:
    return _cached_extract(path, "docx", _raw_extract_docx_lines)


def _raw_extract_xlsx_lines(path: Path) -> List[str]:
    return _cached_extract(path, "xlsx", _raw_extract_xlsx_lines)


def _raw_extract_pdf_pages(path: Path) -> List[Tuple[int, str]]:
    return _cached_extract(path, "pdf", _raw_extract_pdf_pages)


def _raw_extract_docx_lines(path: Path) -> List[str]:
    doc = DocxDocument(str(path))
    lines: List[str] = []
    for para in doc.paragraphs:
        txt = para.text.strip()
        if not txt:
            continue
        style = (para.style.name or "").lower() if para.style else ""
        if "heading" in style:
            m = re.search(r"(\d+)", style)
            lvl = min(6, max(1, int(m.group(1)))) if m else 2
            lines.append(f"{'#' * lvl} {txt}")
        else:
            lines.append(txt)
    for ti, table in enumerate(doc.tables, 1):
        lines.append(f"\n[Table {ti}]")
        for row in table.rows:
            cells = [c.text.strip().replace("\n", " ") for c in row.cells]
            lines.append(" | ".join(cells))
    return lines


def _extract_xlsx_lines(path: Path) -> List[str]:
    wb = load_workbook(str(path), read_only=True, data_only=True)
    lines: List[str] = []
    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            lines.append(f"## Sheet: {sheet_name}")
            row_count = 0
            for row in ws.iter_rows(values_only=True):
                vals = ["" if v is None else str(v).replace("\n", " ") for v in row]
                if any(vals):
                    lines.append(" | ".join(vals))
                    row_count += 1
                if row_count >= 5000:
                    lines.append("... [sheet truncated at 5000 rows]")
                    break
    finally:
        wb.close()
    return lines


def _extract_pdf_pages(path: Path) -> List[Tuple[int, str]]:
    reader = PdfReader(str(path))
    pages: List[Tuple[int, str]] = []
    for idx, page in enumerate(reader.pages, 1):
        txt = (page.extract_text() or "").strip()
        pages.append((idx, txt))
    return pages


@mcp.resource("kb://overview")
def kb_overview() -> str:
    """个人知识库实时一级概览与使用规范。"""
    top_dirs = []
    top_files = 0
    try:
        with os.scandir(KNOWLEDGE_DIR) as it:
            for e in it:
                if e.name.startswith(".") or e.name.startswith("~$") or e.name in IGNORE_DIRS:
                    continue
                if e.is_dir(follow_symlinks=False):
                    top_dirs.append(e.name)
                elif e.is_file(follow_symlinks=False):
                    top_files += 1
    except OSError:
        pass
    return (
        "# PrivateKnowledge 知识库实时概览\n"
        f"- 一级目录 ({len(top_dirs)}): {', '.join(sorted(top_dirs)) or '(无)'}；根目录文件: {top_files}\n"
        f"- 调用规范: {KB_INSTRUCTIONS}\n"
    )


@mcp.prompt()
def knowledge_qa(question: str) -> str:
    """基于 NAS 私有知识库回答问题，并在必要时沉淀新知识。"""
    return (
        f"请通过 PrivateKnowledge MCP 检索我的 NAS 知识库来回答以下问题：\n{question}\n\n"
        "执行流程：\n"
        "1. 先调用 kb_search 提取关键词匹配片段，若不清楚目录结构可先调 kb_list。\n"
        "2. 对命中的长文件或 PDF，先调 kb_outline 看标题/页数结构，再用 kb_read 精准读取相关段落。\n"
        "3. 严格依据知识库中的真实内容回答，并列出参考的文件路径；若知识库未覆盖，请明确告知。\n"
        "4. 若本次梳理出了值得保存的结论且用户要求记录，调用 kb_append 或 kb_write 写回。"
    )


NOISY_LEAF_NAMES = {"node_modules", ".venv", "venv", "__pycache__", "site-packages", "dist", "build"}


def _inspect_dir_quick(dp: Path) -> Tuple[int, int, int]:
    """O(direct children) fast non-recursive scan: (subdirs, files, direct_file_bytes)."""
    subdirs = 0
    files = 0
    fbytes = 0
    try:
        with os.scandir(dp) as it:
            for e in it:
                if e.name.startswith(".") or e.name.startswith("~$") or e.name in IGNORE_DIRS:
                    continue
                try:
                    if e.is_dir(follow_symlinks=False):
                        subdirs += 1
                    elif e.is_file(follow_symlinks=False):
                        files += 1
                        fbytes += e.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
    except OSError:
        pass
    return subdirs, files, fbytes


@mcp.tool(annotations=READ_ONLY)
def kb_list(
    subpath: str = ".",
    depth: int = 1,
    pattern: str = "",
    sort_by: str = "mtime",
    limit: int = 60,
    dirs_only: bool = False,
) -> str:
    """List KB directory (depth 1-4, sort 'mtime'|'name', dirs_only skips files). Collapses huge leaf dirs."""
    depth = max(1, min(depth, 4))
    limit = max(1, min(int(limit), 150))
    try:
        base = _safe_path(subpath)
        if not base.exists():
            return f"Path not found: {subpath}"
        if base.is_file():
            st = base.stat()
            mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
            return f"{_rel(base)} | {_human_size(st.st_size)} | {mtime}"

        items: List[Tuple[float, str, str]] = []
        pat_low = pattern.strip().lower()

        def _walk_dir(cur: Path, cur_depth: int) -> None:
            entries = []
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except OSError:
                return

            entries.sort(key=lambda e: e.name.lower())
            for e in entries:
                if e.name.startswith(".") or e.name.startswith("~$") or e.name in IGNORE_DIRS:
                    continue
                ep = Path(e.path)
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
                if e.is_dir(follow_symlinks=False):
                    subdirs, files, fbytes = _inspect_dir_quick(ep)
                    collapsed = False
                    if cur_depth < depth and not pat_low:
                        is_noisy = ep.name in NOISY_LEAF_NAMES or ep.name.endswith("_extracted")
                        if (subdirs == 0 and files > 20) or (is_noisy and (subdirs + files) > 10):
                            collapsed = True

                    if not pat_low or pat_low in e.name.lower():
                        if collapsed:
                            label = f"D {_rel(ep)}/ ({files} files, {_human_size(fbytes)}, {mtime}, collapsed)"
                        else:
                            label = f"D {_rel(ep)}/ ({subdirs + files} items, {mtime})"
                        items.append((st.st_mtime, _rel(ep), label))

                    if cur_depth < depth and not collapsed:
                        _walk_dir(ep, cur_depth + 1)
                elif not dirs_only and e.is_file(follow_symlinks=False):
                    if pat_low and pat_low not in e.name.lower():
                        continue
                    items.append((st.st_mtime, _rel(ep), f"F {_rel(ep)} ({_human_size(st.st_size)}, {mtime})"))

        _walk_dir(base, 1)

        if sort_by == "mtime":
            items.sort(key=lambda x: (-x[0], x[1]))
        else:
            items.sort(key=lambda x: x[1])

        _audit("kb_list", f"subpath={subpath}, count={len(items)}")
        if not items:
            return f"Knowledge directory '{subpath}' is empty."
        rule_hits = []
        for rf in ("GEMINI.md", "AGENTS.md", "CLAUDE.md", ".cursorrules"):
            rp = base / rf
            try:
                if rp.is_file() and not rp.is_symlink():
                    rule_hits.append(rf)
            except OSError:
                pass
        lines = [x[2] for x in items[:limit]]
        if rule_hits:
            lines.insert(0, f"[Project Rules Detected] {', '.join(rule_hits)} — read and follow before editing.")
        if len(items) > limit:
            lines.append(f"... (+{len(items) - limit} more; pass limit or subpath)")
        out = "\n".join(lines)
        return out[:8000] + ("\n... (truncated at 8000 chars)" if len(out) > 8000 else "")
    except Exception as e:
        return f"Error listing knowledge dir: {e}"


def _collect_office_files(base: Path) -> List[Path]:
    office_files: List[Path] = []
    if base.is_file():
        if base.suffix.lower() in OFFICE_EXTS and base.stat().st_size <= MAX_SEARCH_OFFICE_BYTES:
            office_files.append(base)
        return office_files
    for cur_root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for fn in files:
            if fn.startswith("~$"):
                continue
            fp = Path(cur_root) / fn
            if fp.suffix.lower() in OFFICE_EXTS:
                try:
                    if fp.stat().st_size <= MAX_SEARCH_OFFICE_BYTES:
                        office_files.append(fp)
                except OSError:
                    pass
    return office_files


def _kb_search_single(
    q: str,
    base: Path,
    subpath: str,
    regex: bool,
    case_sensitive: bool,
    max_results: int,
    per_file: int,
    office_files: Optional[List[Path]] = None,
) -> Tuple[List[str], bool]:
    hits: List[str] = []
    rg_cmd = ["rg", "-n", "--no-heading", "--threads", "4", "--max-count", str(per_file), "--max-filesize", "5M", "--glob", "!~$*", "--glob", "!**/~$*"]
    if not case_sensitive:
        rg_cmd.append("-i")
    if not regex:
        rg_cmd.append("-F")
    for ig in IGNORE_DIRS:
        rg_cmd.extend(["--glob", f"!{ig}/**", "--glob", f"!**/{ig}/**"])
    for ext in OFFICE_EXTS:
        rg_cmd.extend(["--glob", f"!*{ext}"])
    for bg in SKIP_BINARY_GLOBS:
        rg_cmd.extend(["--glob", f"!{bg}"])
    rg_cmd.extend([q, str(base)])

    rg_timed_out = False
    try:
        proc = subprocess.run(rg_cmd, capture_output=True, text=True, timeout=45)
        rg_out = proc.stdout or ""
    except subprocess.TimeoutExpired as te:
        rg_timed_out = True
        rg_out = (te.stdout or b"").decode("utf-8", errors="replace") if isinstance(te.stdout, bytes) else (te.stdout or "")

    if rg_out:
        for ln in rg_out.splitlines():
            rel_line = ln.replace(str(KNOWLEDGE_DIR) + "/", "", 1)
            hits.append(rel_line[:160])
            if len(hits) >= max_results:
                break

    if len(hits) < max_results:
        flags = 0 if case_sensitive else re.IGNORECASE
        pat = re.compile(q if regex else re.escape(q), flags)
        files_to_scan = office_files if office_files is not None else _collect_office_files(base)
        for fp in files_to_scan:
            if len(hits) >= max_results:
                break
            ext = fp.suffix.lower()
            rel_p = _rel(fp)
            f_hits = 0
            try:
                if ext == ".pdf":
                    for pg, txt in _extract_pdf_pages(fp):
                        for ln in txt.splitlines():
                            if pat.search(ln):
                                hits.append(f"{rel_p}:p{pg}: {ln.strip()[:150]}")
                                f_hits += 1
                                if len(hits) >= max_results or f_hits >= per_file:
                                    break
                        if len(hits) >= max_results or f_hits >= per_file:
                            break
                elif ext == ".docx":
                    for li, ln in enumerate(_extract_docx_lines(fp), 1):
                        if pat.search(ln):
                            hits.append(f"{rel_p}:L{li}: {ln.strip()[:150]}")
                            f_hits += 1
                            if len(hits) >= max_results or f_hits >= per_file:
                                break
                elif ext == ".xlsx":
                    for li, ln in enumerate(_extract_xlsx_lines(fp), 1):
                        if pat.search(ln):
                            hits.append(f"{rel_p}:L{li}: {ln.strip()[:150]}")
                            f_hits += 1
                            if len(hits) >= max_results or f_hits >= per_file:
                                break
            except Exception:
                continue
    return hits, rg_timed_out


@mcp.tool(annotations=READ_ONLY)
def kb_search(
    query: str = "",
    subpath: str = ".",
    regex: bool = False,
    case_sensitive: bool = False,
    max_results: int = 15,
    per_file: int = 3,
    queries: Optional[List[str]] = None,
) -> str:
    """Full-text/regex search (single query or batch queries[]) across text, code, PDF, DOCX, XLSX."""
    q_list: List[str] = []
    if queries:
        for item in queries[:5]:
            s = str(item or "").strip()
            if s and s not in q_list:
                q_list.append(s)
    if not q_list:
        q = (query or "").strip()
        if q:
            q_list.append(q)
    if not q_list:
        return "Error: provide 'query' or 'queries'."

    max_results = max(1, min(max_results, 40))
    per_file = max(1, min(int(per_file), 10))

    try:
        base = _safe_path(subpath)
        if not base.exists():
            return f"Path not found: {subpath}"

        if len(q_list) == 1:
            q = q_list[0]
            hits, rg_timed_out = _kb_search_single(q, base, subpath, regex, case_sensitive, max_results, per_file)
            _audit("kb_search", f"query={q[:60]}, hits={len(hits)}")
            if not hits:
                if rg_timed_out:
                    return f"Search timed out across '{subpath}' (large file tree); please narrow down 'subpath' (e.g. 'docs')."
                return f"No matches found for '{q}' in '{subpath}'."
            if rg_timed_out:
                hits.append("... (partial results: ripgrep timed out; pass a narrower 'subpath' for complete results)")
            res = "\n".join(hits)
            if len(res) > 5000:
                return res[:5000] + "\n... (truncated at 5000 chars; narrow subpath or query)"
            return res

        office_files = _collect_office_files(base)
        per_q_max = max(3, max_results // len(q_list))
        with ThreadPoolExecutor(max_workers=min(4, len(q_list))) as pool:
            results = list(
                pool.map(
                    lambda q_item: _kb_search_single(
                        q_item, base, subpath, regex, case_sensitive, per_q_max, per_file, office_files=office_files
                    ),
                    q_list,
                )
            )

        blocks: List[str] = []
        total_hits = 0
        for q_item, (q_hits, timed_out) in zip(q_list, results):
            total_hits += len(q_hits)
            header = f"=== Query: {q_item} ({len(q_hits)} hits) ==="
            if not q_hits:
                blocks.append(f"{header}\n(no matches{' - timed out' if timed_out else ''})")
            else:
                body = "\n".join(q_hits)
                if timed_out:
                    body += "\n... (partial: timed out)"
                blocks.append(f"{header}\n{body}")

        _audit("kb_search", f"batch={len(q_list)}, total_hits={total_hits}")
        out = "\n\n".join(blocks)
        if len(out) > 6000:
            return out[:6000] + "\n... (truncated at 6000 chars)"
        return out
    except Exception as e:
        return f"Search error: {e}"


@mcp.tool(annotations=READ_ONLY)
def kb_outline(path: str) -> str:
    """Get file outline (Markdown headings, PDF pages, DOCX headings, XLSX sheets)."""
    try:
        fp = _safe_path(path)
        if not fp.is_file():
            return f"File not found: {path}"
        ext = fp.suffix.lower()
        sz_h = _human_size(fp.stat().st_size)
        _audit("kb_outline", f"path={_rel(fp)}")

        if ext == ".pdf":
            pages = _extract_pdf_pages(fp)
            out = [f"PDF: {_rel(fp)} ({sz_h}, {len(pages)} pages)"]
            for pg, txt in pages[:40]:
                first = next((ln.strip() for ln in txt.splitlines() if ln.strip()), "(empty)")
                out.append(f"p{pg}: {first[:70]}")
            if len(pages) > 40:
                out.append(f"... (+{len(pages) - 40} pages)")
            return "\n".join(out)[:5000]

        if ext == ".docx":
            lines = _extract_docx_lines(fp)
            headings = [f"L{i}: {ln[:100]}" for i, ln in enumerate(lines, 1) if ln.startswith("#") or ln.startswith("[Table")]
            return (f"DOCX: {_rel(fp)} ({sz_h}, {len(lines)} lines)\n" + ("\n".join(headings[:80]) or "(no headings)"))[:5000]

        if ext == ".xlsx":
            lines = _extract_xlsx_lines(fp)
            sheets = [f"L{i}: {ln[:100]}" for i, ln in enumerate(lines, 1) if ln.startswith("## Sheet:")]
            return (f"XLSX: {_rel(fp)} ({sz_h}, {len(lines)} lines)\n" + "\n".join(sheets[:80]))[:5000]

        headings: List[str] = []
        preview: List[str] = []
        total_lines = 0
        capped = False
        with fp.open("r", encoding="utf-8", errors="replace") as f:
            for i, raw_ln in enumerate(f, 1):
                total_lines = i
                ln = raw_ln.rstrip("\r\n")
                if i <= 10:
                    preview.append(f"L{i}: {ln[:100]}")
                if len(headings) < 80 and re.match(r"^\s{0,3}#{1,6}\s+\S", ln):
                    headings.append(f"L{i}: {ln.strip()[:100]}")
                if i >= 20000:
                    capped = True
                    break
        ln_desc = f"{total_lines}+" if capped else str(total_lines)
        if headings:
            return (f"File: {_rel(fp)} ({sz_h}, {ln_desc} lines)\n" + "\n".join(headings))[:5000]
        return (f"File: {_rel(fp)} ({sz_h}, {ln_desc} lines, no headings)\n" + "\n".join(preview))[:5000]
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


@mcp.tool(annotations=READ_ONLY)
def kb_read(path: str, start_line: int = 1, end_line: int = 80, page_start: int = 1, page_end: int = 3) -> str:
    """Read text/DOCX/XLSX by lines (max 200 lines) or PDF by pages. Capped at 8000 chars."""
    try:
        fp = _safe_path(path)
        if not fp.is_file():
            return f"File not found: {path}"
        ext = fp.suffix.lower()
        _audit("kb_read", f"path={_rel(fp)}")

        if ext == ".pdf":
            pages = _extract_pdf_pages(fp)
            total = len(pages)
            p1 = max(1, page_start)
            p2 = min(total, max(p1, page_end))
            chunks = [f"# PDF: {_rel(fp)} (pages {p1}-{p2} of {total})"]
            for pg, txt in pages[p1 - 1 : p2]:
                chunks.append(f"\n--- Page {pg} ---\n{txt or '(no extractable text)'}")
            out = "\n".join(chunks)
            return out[:8000] + ("\n... (truncated at 8000 chars; request fewer pages)" if len(out) > 8000 else "")

        if ext in (".docx", ".xlsx"):
            lines = _extract_docx_lines(fp) if ext == ".docx" else _extract_xlsx_lines(fp)
            total = len(lines)
            s = max(1, start_line)
            e = min(total, max(s, min(end_line, s + 199)))
            if s > total and total > 0:
                return f"File {_rel(fp)} only has {total} lines (requested start_line={s})."
            body = "\n".join(f"{i}: {lines[i - 1][:500]}" for i in range(s, e + 1))
            out = f"File: {_rel(fp)} (lines {s}-{e} of {total})\n{body}"
            return out[:8000] + ("\n... (truncated at 8000 chars; request smaller line range)" if len(out) > 8000 else "")

        s = max(1, start_line)
        e = max(s, min(end_line, s + 199))
        selected: List[str] = []
        last_line_no = 0
        with fp.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                last_line_no = idx
                if idx < s:
                    continue
                if idx > e:
                    break
                clean_line = line.rstrip("\r\n")
                if len(clean_line) > 500:
                    clean_line = clean_line[:500] + "...(line truncated)"
                selected.append(f"{idx}: {clean_line}")
        if not selected and s > last_line_no and last_line_no > 0:
            return f"File {_rel(fp)} only has {last_line_no} lines (requested start_line={s})."
        size = fp.stat().st_size
        total_desc = str(_count_lines_fast(fp)) if size <= 20 * 1024 * 1024 else f"streamed ({_human_size(size)})"
        actual_end = s + len(selected) - 1 if selected else s
        body = "\n".join(selected)
        out = f"File: {_rel(fp)} (lines {s}-{actual_end} of {total_desc})\n{body}"
        return out[:8000] + ("\n... (truncated at 8000 chars; request smaller line range)" if len(out) > 8000 else "")
    except Exception as e:
        return f"Read error: {e}"




@mcp.tool(annotations=READ_ONLY)
def kb_read_batch(
    items: Optional[List[Dict[str, Any]]] = None,
    paths: Optional[List[str]] = None,
    default_start_line: int = 1,
    default_end_line: int = 60,
) -> str:
    """Batch read up to 8 files (paths or items[{path,start_line,end_line,page_start,page_end}]), 12k char cap."""
    targets: List[Dict[str, Any]] = []
    if items:
        targets.extend(items[:8])
    elif paths:
        for p in paths[:8]:
            targets.append({"path": p, "start_line": default_start_line, "end_line": default_end_line})
    else:
        return "Error: provide either 'items' or 'paths'."

    out_parts: List[str] = []
    total_chars = 0
    budget = 12000
    for it in targets:
        p = str(it.get("path", "")).strip()
        if not p:
            continue
        s_line = int(it.get("start_line", default_start_line))
        e_line = int(it.get("end_line", default_end_line))
        p_start = int(it.get("page_start", 1))
        p_end = int(it.get("page_end", 2))
        res = kb_read(p, start_line=s_line, end_line=e_line, page_start=p_start, page_end=p_end)
        block = f"--- {p} ---\n{res}"
        if total_chars + len(block) > budget and out_parts:
            out_parts.append(f"... (batch truncated at {budget} chars budget)")
            break
        out_parts.append(block[:budget - total_chars])
        total_chars += len(out_parts[-1])

    _audit("kb_read_batch", f"count={len(targets)}, chars={total_chars}")
    return "\n\n".join(out_parts)


@mcp.tool()
def kb_write(path: str, content: str, overwrite: bool = False) -> str:
    """Create or overwrite a text/Markdown file."""
    try:
        fp = _safe_path(path)
        if fp.suffix.lower() in OFFICE_EXTS:
            return f"Error: cannot write binary office file directly ({fp.suffix}); write .md or .txt instead."
        if fp.exists() and not overwrite:
            return f"Error: '{_rel(fp)}' already exists. Set overwrite=True or use kb_append / kb_edit."
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        _audit("kb_write", f"path={_rel(fp)}, chars={len(content)}, overwrite={overwrite}")
        return f"Saved '{_rel(fp)}' ({len(content)} chars)."
    except Exception as e:
        return f"Write error: {e}"


@mcp.tool()
def kb_append(path: str, content: str, add_timestamp: bool = True) -> str:
    """Append text to file (creates if missing)."""
    try:
        fp = _safe_path(path)
        if fp.suffix.lower() in OFFICE_EXTS:
            return f"Error: cannot append to binary file ({fp.suffix})."
        fp.parent.mkdir(parents=True, exist_ok=True)
        prefix = ""
        if fp.exists() and fp.stat().st_size > 0:
            sz = fp.stat().st_size
            with fp.open("rb") as rf:
                rf.seek(max(0, sz - 2))
                tail = rf.read(2)
            if tail == b"\n\n":
                prefix = ""
            elif tail.endswith(b"\n"):
                prefix = "\n"
            else:
                prefix = "\n\n"
        ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        block = f"### 更新记录 ({ts})\n{content.strip()}\n" if add_timestamp else f"{content.rstrip()}\n"
        with fp.open("a", encoding="utf-8") as af:
            af.write(prefix + block)
        _audit("kb_append", f"path={_rel(fp)}, chars={len(content)}")
        return f"Appended to '{_rel(fp)}' ({len(content)} chars)."
    except Exception as e:
        return f"Append error: {e}"


@mcp.tool()
def kb_edit(path: str, old_text: str, new_text: str) -> str:
    """Replace unique old_text with new_text in a text file."""
    if not old_text:
        return "Error: old_text cannot be empty."
    try:
        fp = _safe_path(path)
        if not fp.is_file():
            return f"File not found: {path}"
        if fp.suffix.lower() in OFFICE_EXTS:
            return f"Error: cannot edit binary file ({fp.suffix}) directly."
        raw = fp.read_text(encoding="utf-8", errors="replace")
        cnt = raw.count(old_text)
        if cnt == 0:
            return f"Error: old_text not found in '{_rel(fp)}'."
        if cnt > 1:
            return f"Error: old_text matched {cnt} times in '{_rel(fp)}'; provide more context."
        fp.write_text(raw.replace(old_text, new_text, 1), encoding="utf-8")
        _audit("kb_edit", f"path={_rel(fp)}")
        return f"Updated '{_rel(fp)}' successfully."
    except Exception as e:
        return f"Edit error: {e}"


@mcp.tool()
def kb_delete(path: str, confirm: bool = False) -> str:
    """Delete a file (requires confirm=True)."""
    if not confirm:
        return "Refused: set confirm=True to delete a knowledge file."
    try:
        fp = _safe_path(path)
        if fp == KNOWLEDGE_DIR:
            return "Error: cannot delete root knowledge directory."
        if not fp.is_file():
            return f"File not found: {path}"
        rel_p = _rel(fp)
        fp.unlink()
        _audit("kb_delete", f"path={rel_p}")
        return f"Deleted '{rel_p}'."
    except Exception as e:
        return f"Delete error: {e}"




# =====================================================================
# Large File Streaming & Signed Out-of-Band HTTP Transfer
# =====================================================================

_TRANSFER_SECRET_FILE = Path(os.environ.get("TRANSFER_SECRET_FILE", "/data/.transfer_secret"))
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


@mcp.tool(annotations=READ_ONLY)
def kb_file_stat(path: str, compute_hash: bool = True) -> str:
    """Get file size, mtime, mime_type, sha256, and transfer hint."""
    try:
        fp = _safe_path(path)
        if not fp.exists():
            return f"Not found: {path}"
        if fp.is_dir():
            return f"Directory: {_rel(fp)} (use kb_list)"
        st = fp.stat()
        mime, _ = mimetypes.guess_type(fp.name)
        info: Dict[str, Any] = {
            "path": _rel(fp),
            "size_bytes": st.st_size,
            "size_human": _human_size(st.st_size),
            "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "mime_type": mime or "application/octet-stream",
            "recommended_chunk_bytes": DEFAULT_INBAND_CHUNK_BYTES,
            "max_inband_chunk_bytes": MAX_INBAND_CHUNK_BYTES,
            "estimated_inband_chunks": max(1, (st.st_size + DEFAULT_INBAND_CHUNK_BYTES - 1) // DEFAULT_INBAND_CHUNK_BYTES),
            "prefer_transfer_url": st.st_size > 32768,
        }
        if compute_hash:
            info["sha256"] = _stream_sha256(fp)
        _audit("kb_file_stat", f"path={_rel(fp)}, size={st.st_size}")
        return json.dumps(info, ensure_ascii=False)
    except Exception as e:
        return f"Stat error: {e}"


@mcp.tool(annotations=READ_ONLY)
def kb_read_chunk(
    path: str,
    offset: int = 0,
    length: int = DEFAULT_INBAND_CHUNK_BYTES,
    encoding: str = "base64",
) -> str:
    """Read byte chunk (default 16KB, max 512KB; encoding 'base64'|'utf-8'). For large files use kb_create_transfer_url."""
    try:
        fp = _safe_path(path)
        if not fp.is_file():
            return f"File not found: {path}"
        if offset < 0:
            return "Error: offset must be >= 0"
        req_len = max(1, min(int(length), MAX_INBAND_CHUNK_BYTES))
        total = fp.stat().st_size
        if offset >= total:
            return json.dumps(
                {
                    "path": _rel(fp),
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
            # Trim incomplete trailing UTF-8 continuation bytes so multi-byte chars never split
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
                "path": _rel(fp),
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
                "path": _rel(fp),
                "offset": offset,
                "bytes_read": len(raw),
                "next_offset": next_off,
                "total_size": total,
                "eof": next_off >= total,
                "encoding": "base64",
                "chunk_sha256": hashlib.sha256(raw).hexdigest(),
                "data": base64.b64encode(raw).decode("ascii"),
            }
            if len(raw) > 65536:
                payload["tip"] = "Large base64 chunk consumes heavy tokens; prefer kb_create_transfer_url for 0-token HTTP download."
        else:
            return "Error: encoding must be 'base64' or 'utf-8'"

        _audit("kb_read_chunk", f"path={_rel(fp)}, offset={offset}, bytes={payload['bytes_read']}")
        return json.dumps(payload, ensure_ascii=False)
    except Exception as e:
        return f"Read chunk error: {e}"


@mcp.tool()
def kb_write_chunk(
    path: str,
    data: str,
    offset: int = 0,
    encoding: str = "base64",
    mode: str = "write",
    expected_chunk_sha256: str = "",
) -> str:
    """Write byte chunk (mode 'create'|'append'|'write', encoding 'base64'|'utf-8')."""
    try:
        fp = _safe_path(path)
        if fp == KNOWLEDGE_DIR:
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
        _audit("kb_write_chunk", f"path={_rel(fp)}, mode={m}, offset={written_offset}, bytes={len(raw)}")
        return json.dumps(
            {
                "ok": True,
                "path": _rel(fp),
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
def kb_create_transfer_url(
    path: str,
    mode: str = "download",
    ttl_seconds: int = 900,
    overwrite: bool = False,
    max_bytes: int = 0,
) -> str:
    """Create signed 0-token HTTP URL for large file download (Range) or upload (single/chunked)."""
    try:
        fp = _safe_path(path)
        if fp == KNOWLEDGE_DIR:
            return "Error: invalid file path"
        m = mode.lower().strip()
        if m not in ("download", "upload"):
            return "Error: mode must be 'download' or 'upload'"
        if m == "download" and not fp.is_file():
            return f"File not found: {path}"
        if m == "upload" and fp.exists() and not overwrite:
            return f"Error: '{_rel(fp)}' already exists. Set overwrite=True to replace."

        ttl = max(60, min(int(ttl_seconds), 3600))
        nonce = secrets.token_hex(16)
        payload = {
            "path": _rel(fp),
            "mode": m,
            "exp": int(time.time()) + ttl,
            "nonce": nonce,
            "overwrite": bool(overwrite),
            "max_bytes": max(0, int(max_bytes)),
        }
        token = _sign_transfer_token(payload)
        q = urllib.parse.urlencode({"token": token})
        _cleanup_expired_staging()
        _audit("kb_create_transfer_url", f"path={_rel(fp)}, mode={m}, ttl={ttl}")

        if m == "download":
            res = {
                "mode": "download",
                "path": _rel(fp),
                "size_bytes": fp.stat().st_size,
                "expires_in_seconds": ttl,
                "supports_range": True,
                "public_url": f"{PUBLIC_BASE_URL}/transfer/download?{q}",
                "local_url": f"{LOCAL_BASE_URL}/transfer/download?{q}",
            }
        else:
            res = {
                "mode": "upload",
                "path": _rel(fp),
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


@mcp.custom_route("/transfer/download", methods=["GET", "HEAD"])
async def http_transfer_download(request: Request) -> Response:
    token = request.query_params.get("token", "")
    try:
        payload = _verify_transfer_token(token, expected_mode="download")
        fp = _safe_path(payload["path"])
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
        fp = _safe_path(payload["path"])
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
        fp = _safe_path(payload["path"])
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


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
