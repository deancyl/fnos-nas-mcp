import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8765"


def mcp_call(method: str, params: dict | None = None) -> dict:
    req = urllib.request.Request(
        f"{BASE}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read().decode("utf-8")
    if raw.lstrip().startswith("{"):
        return json.loads(raw)
    for ln in raw.splitlines():
        if ln.startswith("data: "):
            return json.loads(ln[6:])
    raise RuntimeError(f"Unexpected MCP response: {raw[:200]}")


def call_tool(name: str, args: dict) -> str:
    res = mcp_call("tools/call", {"name": name, "arguments": args})
    txt = "".join(c.get("text", "") for c in res["result"]["content"] if c.get("type") == "text")
    assert not res["result"].get("isError", False), f"{name} returned error: {txt}"
    return txt


def main() -> int:
    with urllib.request.urlopen(f"{BASE}/", timeout=10) as r:
        h = json.loads(r.read().decode("utf-8"))
    assert h.get("status") == "ok" and h.get("service") == "fnos-t440p-ops", h
    print("[PASS] 1. Health check OK")

    init_res = mcp_call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1.0"}})
    instr = init_res["result"].get("instructions", "")
    assert "workspace_git" in instr and "workspace_fs" in instr, instr
    tools = mcp_call("tools/list", {})["result"]["tools"]
    schema_chars = sum(len(json.dumps(t, ensure_ascii=False)) for t in tools)
    print(f"[PASS] 2. tools/list count={len(tools)}, schema_chars={schema_chars}")
    assert len(tools) == 41
    tool_names = {t["name"] for t in tools}
    assert {"blender_run", "blender_preview", "blender_export"}.issubset(tool_names)

    tmp_dir = "_smoke_gmcp_test"
    try:
        assert "Created directory" in call_tool("workspace_fs", {"action": "mkdir", "src": tmp_dir})
        call_tool("workspace_write", {"rel_path": f"{tmp_dir}/GEMINI.md", "content": "# Rules\n"})
        call_tool("workspace_write", {"rel_path": f"{tmp_dir}/a.py", "content": "def alpha():\n    return 1\n"})
        assert "Copied" in call_tool("workspace_fs", {"action": "copy", "src": f"{tmp_dir}/a.py", "dst": f"{tmp_dir}/b.py"})
        assert "Moved" in call_tool("workspace_fs", {"action": "move", "src": f"{tmp_dir}/b.py", "dst": f"{tmp_dir}/c.py"})
        print("[PASS] 3. workspace_fs mkdir/copy/move")

        s_batch = call_tool("workspace_search", {"queries": ["alpha", "return 1"], "rel_dir": tmp_dir})
        assert "=== Query: alpha" in s_batch and "=== Query: return 1" in s_batch
        print("[PASS] 4. workspace_search batch queries")

        rb_res = call_tool("workspace_multi_edit", {
            "rel_path": f"{tmp_dir}/a.py",
            "edits": [{"old_text": "return 1", "new_text": "return (1"}],
            "verify_cmd": f"python3 -m py_compile {tmp_dir}/a.py",
            "rollback_on_verify_fail": True,
        })
        assert "AUTO-ROLLED BACK" in rb_res
        print("[PASS] 5. workspace_multi_edit auto-rollback")

        call_tool("workspace_run", {"command": f"git -C {tmp_dir} init -b main"})
        call_tool("workspace_write", {"rel_path": f"{tmp_dir}/.env", "content": "TOKEN=abc\n"})
        assert "Denied" in call_tool("workspace_git", {"project_dir": tmp_dir, "action": "stage", "files": [".env"]})
        call_tool("workspace_git", {"project_dir": tmp_dir, "action": "stage", "files": ["a.py", "c.py"]})
        cmt = call_tool("workspace_git", {"project_dir": tmp_dir, "action": "commit", "message": "feat: multiline \"quote\"\n\ndetails"})
        assert "main" in cmt or "quote" in cmt
        assert "def alpha" in call_tool("workspace_git", {"project_dir": tmp_dir, "action": "blame", "path": "a.py"})
        print("[PASS] 6. workspace_git stage/commit/blame")

        assert "Denied (SSRF guard)" in call_tool("probe_sandbox_http", {"url": "http://127.0.0.1:8765/"})
        assert "Denied (SSRF guard)" in call_tool("probe_sandbox_http", {"url": "http://169.254.169.254/latest/meta-data/"})
        print("[PASS] 7. probe_sandbox_http SSRF guards")

        assert "Access denied" in call_tool("github_repo_create", {"name": "other/test", "bind_remote": False})
        print("[PASS] 8. github_repo_create owner guard")

        snap = call_tool("workspace_list", {"rel_path": tmp_dir, "context_snapshot": True})
        assert "[Project Rules Detected] GEMINI.md" in snap and "--- Git ---" in snap
        print("[PASS] 9. workspace_list rule detection & context_snapshot")

        sec_file = f"{tmp_dir}/secret.txt"
        fake_sk = "sk-" + "1234567890abcdef1234567890"
        call_tool("workspace_write", {"rel_path": sec_file, "content": f"KEY={fake_sk}\n"})
        rd_sec = call_tool("workspace_read", {"rel_path": sec_file, "start_line": 1, "end_line": 5})
        assert "[REDACTED:api_key]" in rd_sec and fake_sk not in rd_sec and "| sha256:" in rd_sec
        sha16 = rd_sec.splitlines()[0].split("sha256:")[1].strip()
        assert "REDACTED_PLACEHOLDER_WRITEBACK" in call_tool("workspace_write", {"rel_path": sec_file, "content": "KEY=[REDACTED:api_key]\n"})
        assert "Conflict:" in call_tool("workspace_edit", {"rel_path": sec_file, "old_text": "KEY=", "new_text": "K=", "expected_sha256": "0000000000000000"})
        assert "Successfully applied" in call_tool("workspace_edit", {"rel_path": sec_file, "old_text": "KEY=", "new_text": "K=", "expected_sha256": sha16})
        ckpts = call_tool("workspace_fs", {"action": "checkpoints", "src": "secret.txt"})
        first_ckpt = ckpts.splitlines()[0].split(" (", 1)[0]
        assert "Restored" in call_tool("workspace_fs", {"action": "restore_checkpoint", "src": first_ckpt, "dst": sec_file})
        print("[PASS] 10. secret redaction, writeback guard, CAS sha256 & checkpoint restore")

        b_err = call_tool("blender_run", {})
        assert "either 'code' or 'script_path'" in b_err
        b_missing = call_tool("blender_preview", {"model_path": f"{tmp_dir}/nonexistent.blend"})
        assert "not found" in b_missing.lower()
        print("[PASS] 11. blender tool schemas & input validation")
    finally:
        call_tool("workspace_fs", {"action": "delete", "src": tmp_dir})
    print("ALL_GMCP_SMOKE_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
