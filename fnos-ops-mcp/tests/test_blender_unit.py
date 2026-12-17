import base64
import json
import shutil
import sys
import tempfile
import types
from pathlib import Path
from unittest.mock import patch

import httpx
from starlette.testclient import TestClient

REPO_OPS = Path(__file__).resolve().parents[1]
WORKER_DIR = REPO_OPS / "blender-worker"


def test_worker_asgi():
    sys.path.insert(0, str(WORKER_DIR))
    import worker

    tmp_ws = Path(tempfile.mkdtemp(prefix="test_bw_ws_"))
    try:
        worker.WORKSPACE_DIR = tmp_ws.resolve()
        worker.TMP_ROOT = worker.WORKSPACE_DIR / ".mcp_tasks" / "blender_tmp"
        worker._CACHED_VERSION = None
        worker._CACHED_DEVICES = None

        client = TestClient(worker.app)

        with patch.object(worker.subprocess, "run") as m_run, \
             patch.object(worker, "_run_blender_cmd") as m_cmd:
            m_run.return_value = types.SimpleNamespace(returncode=0, stdout="Blender 4.2.4\n", stderr="")
            m_cmd.return_value = types.SimpleNamespace(returncode=0, stdout='__DEV__:["CUDA:NVIDIA RTX", "CPU:Intel"]\n', stderr="")
            r = client.get("/health")
            assert r.status_code == 200, r.text
            assert r.json()["blender"] == "Blender 4.2.4", r.json()
            assert "CUDA:NVIDIA RTX" in r.json()["cycles_devices"], r.json()
        print("[PASS] W1. worker /health")

        for bad in ["../etc/passwd", "/etc/passwd", ".git-credentials", ".mcp_tasks/.transfer_secret", ".mcp_checkpoints/foo"]:
            try:
                worker._safe_ws_path(bad)
                raise AssertionError(f"Expected ValueError for {bad}")
            except ValueError:
                pass
        print("[PASS] W2. worker path traversal & sensitive path guards")

        (tmp_ws / "make_cube.py").write_text("import bpy\nbpy.ops.mesh.primitive_cube_add()\n", encoding="utf-8")

        def fake_blender_run(args, timeout_sec=180):
            meta = {"objects": 1, "meshes": 1, "vertices": 8, "faces": 6, "materials": 0, "bbox_size": [2.0, 2.0, 2.0]}
            return types.SimpleNamespace(
                returncode=0,
                stdout="Building cube...\n__BLENDER_META__:" + json.dumps(meta) + "\n",
                stderr="",
            )

        with patch.object(worker, "_run_blender_cmd", side_effect=fake_blender_run):
            r = client.post("/run", json={"script_rel_path": "make_cube.py", "save_blend_rel_path": "out/cube.blend"})
            assert r.status_code == 200, r.text
            d = r.json()
            assert d["ok"] is True and d["meta"]["vertices"] == 8, d
        print("[PASS] W3. worker /run")

        (tmp_ws / "out").mkdir(exist_ok=True)
        (tmp_ws / "out/cube.blend").write_bytes(b"BLENDER-fake")

        def fake_preview_blender(args, timeout_sec=240):
            py_path = Path(args[-1])
            txt = py_path.read_text(encoding="utf-8")
            for line in txt.splitlines():
                if line.startswith("OUT_DIR = "):
                    out_dir = Path(eval(line.split("=", 1)[1].strip()))
                    for i, vn in enumerate(["front", "side", "top", "persp"]):
                        (out_dir / f"view_{i:02d}_{vn}.png").write_bytes(b"\x89PNG\r\n\x1a\n")
                    break
            meta = {"meshes": 1, "vertices": 8, "faces": 6, "bbox_size": [2.0, 2.0, 2.0], "engine": "WORKBENCH", "views": "quad", "rendered_count": 4}
            return types.SimpleNamespace(returncode=0, stdout="__BLENDER_META__:" + json.dumps(meta), stderr="")

        def fake_ffmpeg(cmd, **_kwargs):
            out_file = Path(cmd[-1])
            out_file.write_bytes(b"\xff\xd8\xff\xe0FAKEJPEG")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(worker, "_run_blender_cmd", side_effect=fake_preview_blender), \
             patch.object(worker.subprocess, "run", side_effect=fake_ffmpeg):
            r = client.post("/preview", json={"model_rel_path": "out/cube.blend", "views": "quad", "engine": "WORKBENCH"})
            assert r.status_code == 200, r.text
            d = r.json()
            assert d["ok"] is True
            assert base64.b64decode(d["image_base64"]).startswith(b"\xff\xd8\xff"), d
        print("[PASS] W4. worker /preview quad")

        r_bad = client.post("/export", json={"blend_rel_path": "out/cube.blend", "output_rel_path": "out/cube.exe", "format": "EXE"})
        assert r_bad.status_code == 400

        def fake_export_blender(args, timeout_sec=180):
            (tmp_ws / "out/cube.glb").write_bytes(b"glTF\x02\x00\x00\x00")
            meta = {"exported": str(tmp_ws / "out/cube.glb"), "format": "GLB", "size_bytes": 8, "meshes": 1, "vertices": 8, "faces": 6}
            return types.SimpleNamespace(returncode=0, stdout="__BLENDER_META__:" + json.dumps(meta), stderr="")

        with patch.object(worker, "_run_blender_cmd", side_effect=fake_export_blender):
            r = client.post("/export", json={"blend_rel_path": "out/cube.blend", "output_rel_path": "out/cube.glb", "format": "GLB"})
            assert r.status_code == 200, r.text
            assert r.json()["meta"]["format"] == "GLB"
        print("[PASS] W5. worker /export")
    finally:
        shutil.rmtree(tmp_ws, ignore_errors=True)
        sys.path.remove(str(WORKER_DIR))


def test_server_mcp_integration():
    sys.path.insert(0, str(REPO_OPS))
    import server

    tmp_ws = Path(tempfile.mkdtemp(prefix="test_gmcp_ws_"))
    try:
        server.WORKSPACE_DIR = tmp_ws.resolve()
        server.TASKS_DIR = server.WORKSPACE_DIR / ".mcp_tasks"
        server.CHECKPOINTS_DIR = server.WORKSPACE_DIR / ".mcp_checkpoints"
        server.TMP_STAGING_DIR = server.WORKSPACE_DIR / ".mcp_transfer_tmp"
        server.AUDIT_LOG = server.WORKSPACE_DIR / "mcp_audit.log"

        tools = server.mcp._tool_manager.list_tools()
        names = {t.name for t in tools}
        assert len(tools) == 41, f"Expected 41 tools, got {len(tools)}: {sorted(names)}"
        assert {"blender_run", "blender_preview", "blender_export"}.issubset(names)
        print(f"[PASS] S1. server.py tool count={len(tools)} (includes all 3 blender_* tools)")

        assert "either 'code' or 'script_path'" in server.blender_run()
        assert "Script not found" in server.blender_run(script_path="missing.py")
        assert "Model file not found" in server.blender_preview(model_path="missing.blend")

        with patch.object(server.httpx, "post", side_effect=httpx.ConnectError("connection refused")):
            msg = server.blender_run(code="import bpy")
            assert "Blender Sidecar worker unreachable" in msg, msg
        print("[PASS] S2. server.py validation & unreachable worker graceful message")

        (tmp_ws / "scene.blend").write_bytes(b"OLD_BLEND")
        fake_sk = "sk-" + "1234567890abcdef1234567890"

        def mock_post_run(url, json=None, timeout=None):
            assert url.endswith("/run")
            assert (tmp_ws / json["script_rel_path"]).is_file()
            return types.SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "ok": True,
                    "meta": {"meshes": 1, "vertices": 24, "faces": 12},
                    "stdout": f"Created mesh; token={fake_sk}",
                    "stderr": "",
                },
                text="",
            )

        with patch.object(server.httpx, "post", side_effect=mock_post_run):
            res_str = server.blender_run(code="import bpy\n", save_blend="scene.blend")
            res_obj = json.loads(res_str)
            assert res_obj["ok"] is True
            assert "[REDACTED:api_key]" in res_obj["stdout"] and fake_sk not in res_obj["stdout"]
            assert not list((tmp_ws / ".mcp_tasks").glob("blender_job_*.py"))
            ckpts = list((tmp_ws / ".mcp_checkpoints").glob("*scene.blend*"))
            assert len(ckpts) == 1, f"Expected checkpoint, got {ckpts}"
        print("[PASS] S3. server.py blender_run (inline code cleanup + checkpoint + secret redaction)")

        def mock_post_preview(url, json=None, timeout=None):
            assert url.endswith("/preview")
            return types.SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "ok": True,
                    "meta": {"meshes": 1, "views": "quad", "engine": "WORKBENCH"},
                    "image_base64": base64.b64encode(b"\xff\xd8\xff\xe0JPEGDATA").decode("ascii"),
                },
                text="",
            )

        with patch.object(server.httpx, "post", side_effect=mock_post_preview):
            prev = server.blender_preview(model_path="scene.blend", views="quad")
            assert isinstance(prev, list) and len(prev) == 2, prev
            assert json.loads(prev[0])["ok"] is True
            assert isinstance(prev[1], server.Image) and prev[1].data.startswith(b"\xff\xd8\xff")
        print("[PASS] S4. server.py blender_preview ImageContent return")

        def mock_post_export(url, json=None, timeout=None):
            assert url.endswith("/export")
            return types.SimpleNamespace(
                status_code=200,
                json=lambda: {"ok": True, "meta": {"format": "GLB", "size_bytes": 1024}},
                text="",
            )

        with patch.object(server.httpx, "post", side_effect=mock_post_export):
            exp = json.loads(server.blender_export(blend_file="scene.blend", output_path="out/model.glb", fmt="GLB"))
            assert exp["ok"] is True and exp["meta"]["format"] == "GLB"
        print("[PASS] S5. server.py blender_export")
    finally:
        shutil.rmtree(tmp_ws, ignore_errors=True)
        sys.path.remove(str(REPO_OPS))


if __name__ == "__main__":
    test_worker_asgi()
    test_server_mcp_integration()
    print("ALL_BLENDER_UNIT_TESTS_PASSED")
