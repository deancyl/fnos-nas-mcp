import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8766"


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
    assert h.get("status") == "ok" and h.get("service") == "PrivateKnowledge", h
    print("[PASS] 1. Health check OK")

    init_res = mcp_call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1.0"}})
    assert "Token-saving" in init_res["result"].get("instructions", "")
    tools = mcp_call("tools/list", {})["result"]["tools"]
    schema_chars = sum(len(json.dumps(t, ensure_ascii=False)) for t in tools)
    print(f"[PASS] 2. tools/list count={len(tools)}, schema_chars={schema_chars}")
    assert len(tools) == 13

    tmp_dir = "_smoke_pk_suite"
    created = []
    try:
        call_tool("kb_write", {"path": f"{tmp_dir}/GEMINI.md", "content": "# Rules\nalpha_keyword\n", "overwrite": True})
        created.append(f"{tmp_dir}/GEMINI.md")
        call_tool("kb_write", {"path": f"{tmp_dir}/notes.md", "content": "# Notes\nbeta_keyword\n", "overwrite": True})
        created.append(f"{tmp_dir}/notes.md")
        for i in range(22):
            p = f"{tmp_dir}/leaf_extracted/f_{i}.csv"
            call_tool("kb_write", {"path": p, "content": "col1,col2\n1,2\n", "overwrite": True})
            created.append(p)

        lst = call_tool("kb_list", {"subpath": tmp_dir, "depth": 2})
        assert "[Project Rules Detected] GEMINI.md" in lst and "collapsed" in lst
        dirs_only = call_tool("kb_list", {"subpath": tmp_dir, "depth": 2, "dirs_only": True})
        assert not any(ln.startswith("F ") for ln in dirs_only.splitlines())
        print("[PASS] 3. kb_list folding, dirs_only & rule detection")

        s_batch = call_tool("kb_search", {"queries": ["alpha_keyword", "beta_keyword"], "subpath": tmp_dir})
        assert "=== Query: alpha_keyword" in s_batch and "=== Query: beta_keyword" in s_batch
        print("[PASS] 4. kb_search batch queries")

        outl = call_tool("kb_outline", {"path": f"{tmp_dir}/notes.md"})
        assert "Notes" in outl
        rb = call_tool("kb_read_batch", {"paths": [f"{tmp_dir}/GEMINI.md", f"{tmp_dir}/notes.md"]})
        assert "alpha_keyword" in rb and "beta_keyword" in rb
        st = json.loads(call_tool("kb_file_stat", {"path": f"{tmp_dir}/notes.md", "compute_hash": True}))
        assert st["recommended_chunk_bytes"] == 16384 and "sha256" in st
        print("[PASS] 5. kb_outline/read_batch/file_stat lifecycle")
    finally:
        for fp in created:
            try:
                call_tool("kb_delete", {"path": fp, "confirm": True})
            except Exception:
                pass
    print("ALL_PK_SMOKE_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
