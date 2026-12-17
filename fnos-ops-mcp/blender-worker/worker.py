import json
import math
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

WORKSPACE_DIR = Path("/workspace").resolve()
TMP_ROOT = WORKSPACE_DIR / ".mcp_tasks" / "blender_tmp"
BLENDER_BIN = os.environ.get("BLENDER_BIN", "/usr/local/bin/blender")
SENSITIVE_PREFIXES = (
    ".git-credentials",
    ".mcp_tasks/.transfer_secret",
    ".mcp_checkpoints",
    "colab-bridge/data/tokens",
)

_CACHED_VERSION: Optional[str] = None
_CACHED_DEVICES: Optional[List[str]] = None


def _get_blender_info() -> Dict[str, Any]:
    global _CACHED_VERSION, _CACHED_DEVICES
    if _CACHED_VERSION is None:
        try:
            res = subprocess.run([BLENDER_BIN, "--version"], capture_output=True, text=True, timeout=15)
            _CACHED_VERSION = res.stdout.splitlines()[0].strip() if (res.returncode == 0 and res.stdout) else "unknown"
        except Exception as e:
            _CACHED_VERSION = f"unknown ({e})"
    if _CACHED_DEVICES is None:
        probe_expr = (
            "import json, bpy; "
            "p=bpy.context.preferences.addons['cycles'].preferences; "
            "found=[]; "
            "[ (setattr(p,'compute_device_type',t), p.get_devices(), "
            "[found.append(f'{d.type}:{d.name}') for d in p.devices if d.type==t]) "
            "for t in ('OPTIX','CUDA','CPU') ]; "
            "print('__DEV__:' + json.dumps(found))"
        )
        try:
            res = _run_blender_cmd(["--python-expr", probe_expr], timeout_sec=20)
            devs: List[str] = []
            for ln in (res.stdout or "").splitlines():
                if ln.startswith("__DEV__:"):
                    devs = json.loads(ln[len("__DEV__:") :])
            _CACHED_DEVICES = devs or ["CPU"]
        except Exception:
            _CACHED_DEVICES = ["CPU"]
    return {"blender": _CACHED_VERSION, "cycles_devices": _CACHED_DEVICES}


def _safe_ws_path(rel_path: str) -> Path:
    raw = (rel_path or "").strip()
    if not raw or raw.startswith("/") or raw.startswith("\\") or os.path.isabs(raw) or ".." in Path(raw).parts:
        raise ValueError(f"Invalid relative path: {rel_path}")
    for pref in SENSITIVE_PREFIXES:
        if raw == pref or raw.startswith(pref + "/"):
            raise ValueError(f"Access denied to sensitive path: {rel_path}")
    resolved = (WORKSPACE_DIR / raw).resolve()
    if resolved != WORKSPACE_DIR and WORKSPACE_DIR not in resolved.parents:
        raise ValueError(f"Path escapes workspace: {rel_path}")
    return resolved


def _run_blender_cmd(args: List[str], timeout_sec: int = 180) -> subprocess.CompletedProcess:
    cmd = [BLENDER_BIN, "-b", "--factory-startup"] + args
    env = os.environ.copy()
    env.setdefault("HOME", "/tmp")
    return subprocess.run(
        cmd,
        cwd=str(WORKSPACE_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=max(10, min(int(timeout_sec), 600)),
    )


def _extract_meta(stdout: str) -> Dict[str, Any]:
    for line in reversed((stdout or "").splitlines()):
        if line.startswith("__BLENDER_META__:"):
            try:
                return json.loads(line[len("__BLENDER_META__:") :])
            except Exception:
                pass
    return {}


async def health(_request: Request) -> JSONResponse:
    info = _get_blender_info()
    return JSONResponse({"status": "ok", "service": "fnos-blender-worker", **info})


async def run_script(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400)

    script_rel = (body.get("script_rel_path") or "").strip()
    blend_rel = (body.get("blend_rel_path") or "").strip()
    save_blend_rel = (body.get("save_blend_rel_path") or "").strip()
    clean_scene = bool(body.get("clean_scene", True))
    timeout_sec = int(body.get("timeout_sec", 180))

    if not script_rel:
        return JSONResponse({"ok": False, "error": "script_rel_path is required"}, status_code=400)

    try:
        script_fp = _safe_ws_path(script_rel)
        if not script_fp.is_file():
            return JSONResponse({"ok": False, "error": f"Script not found: {script_rel}"}, status_code=404)
        blend_fp = _safe_ws_path(blend_rel) if blend_rel else None
        if blend_fp and not blend_fp.is_file():
            return JSONResponse({"ok": False, "error": f"Blend file not found: {blend_rel}"}, status_code=404)
        save_fp = _safe_ws_path(save_blend_rel) if save_blend_rel else None
    except ValueError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)

    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    job_id = uuid.uuid4().hex[:8]
    wrapper_fp = TMP_ROOT / f"run_wrap_{job_id}.py"
    wrapper_code = f"""
import json, runpy, sys, traceback
import bpy
from mathutils import Vector

CLEAN_SCENE = {repr(clean_scene)}
HAS_BLEND = {repr(bool(blend_fp))}
SCRIPT_PATH = {repr(str(script_fp))}
SAVE_PATH = {repr(str(save_fp) if save_fp else "")}

if CLEAN_SCENE and not HAS_BLEND:
    bpy.ops.wm.read_factory_settings(use_empty=True)

try:
    runpy.run_path(SCRIPT_PATH, run_name="__main__")
except Exception:
    traceback.print_exc()
    sys.exit(1)

if SAVE_PATH:
    import os
    os.makedirs(os.path.dirname(SAVE_PATH), exist_ok=True)
    bpy.ops.wm.save_as_mainfile(filepath=SAVE_PATH)

meshes = [o for o in bpy.data.objects if o.type == "MESH"]
verts = sum(len(o.data.vertices) for o in meshes)
faces = sum(len(o.data.polygons) for o in meshes)
mins = [float("inf")] * 3
maxs = [float("-inf")] * 3
for o in meshes:
    for corner in o.bound_box:
        wc = o.matrix_world @ Vector(corner)
        for i in range(3):
            mins[i] = min(mins[i], wc[i])
            maxs[i] = max(maxs[i], wc[i])
bbox_size = [round(maxs[i] - mins[i], 4) for i in range(3)] if meshes else [0.0, 0.0, 0.0]

meta = {{
    "objects": len(bpy.data.objects),
    "meshes": len(meshes),
    "vertices": verts,
    "faces": faces,
    "materials": len(bpy.data.materials),
    "bbox_size": bbox_size,
    "saved_blend": SAVE_PATH or None,
}}
print("__BLENDER_META__:" + json.dumps(meta, ensure_ascii=False))
"""
    try:
        wrapper_fp.write_text(wrapper_code, encoding="utf-8")
        cmd_args = []
        if blend_fp:
            cmd_args.append(str(blend_fp))
        cmd_args.extend(["--python-exit-code", "1", "--python", str(wrapper_fp)])
        res = _run_blender_cmd(cmd_args, timeout_sec=timeout_sec)
        meta = _extract_meta(res.stdout)
        return JSONResponse(
            {
                "ok": res.returncode == 0,
                "returncode": res.returncode,
                "meta": meta,
                "stdout": res.stdout[-4000:],
                "stderr": res.stderr[-2000:],
            },
            status_code=200 if res.returncode == 0 else 422,
        )
    except subprocess.TimeoutExpired:
        return JSONResponse({"ok": False, "error": f"Blender script timed out after {timeout_sec}s"}, status_code=504)
    finally:
        wrapper_fp.unlink(missing_ok=True)


async def preview_model(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400)

    model_rel = (body.get("model_rel_path") or "").strip()
    views = (body.get("views") or "quad").strip().lower()
    engine = (body.get("engine") or "WORKBENCH").strip().upper()
    device = (body.get("device") or "AUTO").strip().upper()
    samples = max(4, min(int(body.get("samples", 16)), 128))
    width = max(256, min(int(body.get("width", 640)), 1920))
    height = max(256, min(int(body.get("height", 480)), 1080))
    frames = max(8, min(int(body.get("frames", 24)), 60))
    fps = max(6, min(int(body.get("fps", 12)), 30))
    output_rel = (body.get("output_rel_path") or "").strip()
    timeout_sec = int(body.get("timeout_sec", 240))

    if not model_rel:
        return JSONResponse({"ok": False, "error": "model_rel_path is required"}, status_code=400)
    if engine not in {"WORKBENCH", "CYCLES"}:
        engine = "WORKBENCH"
    if views not in {"quad", "front", "side", "top", "persp", "turntable"}:
        return JSONResponse({"ok": False, "error": f"Unsupported views mode: {views}"}, status_code=400)

    try:
        model_fp = _safe_ws_path(model_rel)
        if not model_fp.is_file():
            return JSONResponse({"ok": False, "error": f"Model file not found: {model_rel}"}, status_code=404)
        out_fp = _safe_ws_path(output_rel) if output_rel else None
    except ValueError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)

    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    job_dir = Path(tempfile.mkdtemp(prefix="prev_", dir=str(TMP_ROOT)))
    script_fp = job_dir / "preview_runner.py"

    preview_py = f"""
import json, math, os, sys
import bpy
from mathutils import Vector

MODEL_PATH = {repr(str(model_fp))}
OUT_DIR = {repr(str(job_dir))}
VIEWS = {repr(views)}
ENGINE = {repr(engine)}
DEVICE = {repr(device)}
SAMPLES = {samples}
WIDTH = {width}
HEIGHT = {height}
FRAMES = {frames}

ext = os.path.splitext(MODEL_PATH)[1].lower()
if ext == ".blend":
    bpy.ops.wm.open_mainfile(filepath=MODEL_PATH)
else:
    bpy.ops.wm.read_factory_settings(use_empty=True)
    if ext in (".glb", ".gltf"):
        bpy.ops.import_scene.gltf(filepath=MODEL_PATH)
    elif ext == ".obj":
        bpy.ops.wm.obj_import(filepath=MODEL_PATH)
    elif ext == ".fbx":
        bpy.ops.import_scene.fbx(filepath=MODEL_PATH)
    elif ext == ".stl":
        bpy.ops.wm.stl_import(filepath=MODEL_PATH)
    else:
        print(f"Unsupported model extension: {{ext}}", file=sys.stderr)
        sys.exit(2)

meshes = [o for o in bpy.data.objects if o.type == "MESH"]
if not meshes:
    print("No mesh objects found in scene", file=sys.stderr)
    sys.exit(3)

mins = [float("inf")] * 3
maxs = [float("-inf")] * 3
for o in meshes:
    for c in o.bound_box:
        wc = o.matrix_world @ Vector(c)
        for i in range(3):
            mins[i] = min(mins[i], wc[i])
            maxs[i] = max(maxs[i], wc[i])

center = Vector([(mins[i] + maxs[i]) * 0.5 for i in range(3)])
dims = [maxs[i] - mins[i] for i in range(3)]
radius = max(0.25, math.sqrt(sum(d * d for d in dims)) * 0.5)

scene = bpy.context.scene
scene.render.image_settings.file_format = "PNG"
scene.render.resolution_x = WIDTH
scene.render.resolution_y = HEIGHT
scene.render.resolution_percentage = 100

if ENGINE == "CYCLES":
    scene.render.engine = "CYCLES"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    active_dev = "CPU"
    if DEVICE in ("AUTO", "GPU", "CUDA", "OPTIX"):
        order = ("OPTIX", "CUDA") if DEVICE in ("AUTO", "GPU") else (DEVICE,)
        for dtype in order:
            try:
                prefs.compute_device_type = dtype
                prefs.get_devices()
                gpus = [d for d in prefs.devices if d.type == dtype]
                if gpus:
                    for d in prefs.devices:
                        d.use = (d.type == dtype)
                    scene.cycles.device = "GPU"
                    active_dev = dtype
                    break
            except Exception:
                continue
    if active_dev == "CPU":
        scene.cycles.device = "CPU"
    scene.cycles.samples = SAMPLES
    scene.cycles.use_denoising = True
    # Ensure world ambient & 3-point lighting if scene has no lights
    if not [o for o in bpy.data.objects if o.type == "LIGHT"]:
        for name, loc, energy in [
            ("KeyLight", (center.x + radius * 2.2, center.y - radius * 2.2, center.z + radius * 2.5), 1200 * radius),
            ("FillLight", (center.x - radius * 2.5, center.y - radius * 1.5, center.z + radius * 1.2), 450 * radius),
            ("RimLight", (center.x, center.y + radius * 2.8, center.z + radius * 2.0), 600 * radius),
        ]:
            ld = bpy.data.lights.new(name=name, type="POINT")
            ld.energy = max(50.0, energy)
            lo = bpy.data.objects.new(name=name, object_data=ld)
            lo.location = loc
            scene.collection.objects.link(lo)
    if scene.world is None:
        scene.world = bpy.data.worlds.new("PreviewWorld")
    scene.world.use_nodes = True
    bg = scene.world.node_tree.nodes.get("Background")
    if bg:
        bg.inputs[0].default_value = (0.12, 0.13, 0.15, 1.0)
        bg.inputs[1].default_value = 0.8
else:
    scene.render.engine = "BLENDER_WORKBENCH"
    scene.display.shading.light = "STUDIO"
    scene.display.shading.color_type = "MATERIAL"
    scene.display.shading.show_object_outline = True

cam_data = bpy.data.cameras.new("PreviewCam")
cam_data.lens = 42.0
cam_obj = bpy.data.objects.new("PreviewCam", cam_data)
scene.collection.objects.link(cam_obj)
scene.camera = cam_obj

dist = radius * 2.85

def aim_at(cam, loc):
    cam.location = Vector(loc)
    direction = center - cam.location
    cam.rotation_euler = direction.to_track_quat("-Z", "Y").to_euler()

rendered = []
if VIEWS == "turntable":
    for idx in range(FRAMES):
        ang = (2.0 * math.pi * idx) / FRAMES
        loc = (center.x + dist * math.cos(ang), center.y + dist * math.sin(ang), center.z + radius * 0.75)
        aim_at(cam_obj, loc)
        out_f = os.path.join(OUT_DIR, f"frame_{{idx:03d}}.png")
        scene.render.filepath = out_f
        bpy.ops.render.render(write_still=True)
        rendered.append(out_f)
else:
    view_map = {{
        "front": (center.x, center.y - dist, center.z + radius * 0.15),
        "side": (center.x + dist, center.y, center.z + radius * 0.15),
        "top": (center.x, center.y - 0.001, center.z + dist),
        "persp": (center.x + dist * 0.72, center.y - dist * 0.72, center.z + dist * 0.52),
    }}
    targets = ["front", "side", "top", "persp"] if VIEWS == "quad" else [VIEWS]
    for idx, vname in enumerate(targets):
        aim_at(cam_obj, view_map[vname])
        out_f = os.path.join(OUT_DIR, f"view_{{idx:02d}}_{{vname}}.png")
        scene.render.filepath = out_f
        bpy.ops.render.render(write_still=True)
        rendered.append(out_f)

meta = {{
    "meshes": len(meshes),
    "vertices": sum(len(o.data.vertices) for o in meshes),
    "faces": sum(len(o.data.polygons) for o in meshes),
    "bbox_size": [round(d, 4) for d in dims],
    "engine": ENGINE,
    "views": VIEWS,
    "rendered_count": len(rendered),
}}
print("__BLENDER_META__:" + json.dumps(meta, ensure_ascii=False))
"""
    try:
        script_fp.write_text(preview_py, encoding="utf-8")
        res = _run_blender_cmd(["--python-exit-code", "1", "--python", str(script_fp)], timeout_sec=timeout_sec)
        if res.returncode != 0:
            return JSONResponse(
                {"ok": False, "error": res.stderr[-1500:] or res.stdout[-1500:]},
                status_code=422,
            )
        meta = _extract_meta(res.stdout)

        if views == "turntable":
            mp4_target = out_fp or (TMP_ROOT / f"turntable_{uuid.uuid4().hex[:6]}.mp4")
            mp4_target.parent.mkdir(parents=True, exist_ok=True)
            ff_vid = subprocess.run(
                [
                    "ffmpeg", "-v", "error", "-y", "-framerate", str(fps),
                    "-i", str(job_dir / "frame_%03d.png"),
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
                    str(mp4_target),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if ff_vid.returncode != 0:
                return JSONResponse({"ok": False, "error": f"ffmpeg video error: {ff_vid.stderr[:500]}"}, status_code=500)
            # Also build 6-frame contact sheet jpeg for AI inspection
            sheet_fp = job_dir / "sheet.jpg"
            step = max(1, frames // 6)
            ff_sheet = subprocess.run(
                [
                    "ffmpeg", "-v", "error", "-y", "-i", str(mp4_target),
                    "-vf", f"select=not(mod(n\\,{step})),scale=320:-2,tile=3x2",
                    "-frames:v", "1", "-q:v", "4", str(sheet_fp),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            jpeg_path = sheet_fp if sheet_fp.is_file() else (job_dir / "frame_000.png")
            meta["video_rel_path"] = str(mp4_target.relative_to(WORKSPACE_DIR)).replace("\\", "/")
            import base64
            return JSONResponse({
                "ok": True,
                "meta": meta,
                "image_base64": base64.b64encode(jpeg_path.read_bytes()).decode("ascii"),
            })

        # Single or quad image
        pngs = sorted(job_dir.glob("view_*.png"))
        if not pngs:
            return JSONResponse({"ok": False, "error": "No preview images rendered"}, status_code=500)
        final_jpg = out_fp if (out_fp and out_fp.suffix.lower() in {".jpg", ".jpeg"}) else (job_dir / "preview.jpg")
        final_jpg.parent.mkdir(parents=True, exist_ok=True)
        if len(pngs) == 4:
            ff = subprocess.run(
                [
                    "ffmpeg", "-v", "error", "-y",
                    "-i", str(pngs[0]), "-i", str(pngs[1]), "-i", str(pngs[2]), "-i", str(pngs[3]),
                    "-filter_complex", "[0:v][1:v]hstack=inputs=2[top];[2:v][3:v]hstack=inputs=2[bot];[top][bot]vstack=inputs=2",
                    "-q:v", "4", str(final_jpg),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
        else:
            ff = subprocess.run(
                ["ffmpeg", "-v", "error", "-y", "-i", str(pngs[0]), "-q:v", "4", str(final_jpg)],
                capture_output=True,
                text=True,
                timeout=30,
            )
        if ff.returncode != 0 or not final_jpg.is_file():
            return JSONResponse({"ok": False, "error": f"ffmpeg preview error: {ff.stderr[:500]}"}, status_code=500)
        if out_fp and out_fp != final_jpg:
            out_fp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(final_jpg, out_fp)
            meta["output_rel_path"] = str(out_fp.relative_to(WORKSPACE_DIR)).replace("\\", "/")

        import base64
        return JSONResponse({
            "ok": True,
            "meta": meta,
            "image_base64": base64.b64encode(final_jpg.read_bytes()).decode("ascii"),
        })
    except subprocess.TimeoutExpired:
        return JSONResponse({"ok": False, "error": f"Preview timed out after {timeout_sec}s"}, status_code=504)
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)


async def export_model(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body"}, status_code=400)

    blend_rel = (body.get("blend_rel_path") or "").strip()
    output_rel = (body.get("output_rel_path") or "").strip()
    fmt = (body.get("format") or "GLB").strip().upper()
    apply_mods = bool(body.get("apply_modifiers", True))
    timeout_sec = int(body.get("timeout_sec", 180))

    if not blend_rel or not output_rel:
        return JSONResponse({"ok": False, "error": "blend_rel_path and output_rel_path are required"}, status_code=400)
    if fmt not in {"GLB", "GLTF", "FBX", "OBJ", "STL"}:
        return JSONResponse({"ok": False, "error": f"Unsupported export format: {fmt}"}, status_code=400)

    try:
        blend_fp = _safe_ws_path(blend_rel)
        if not blend_fp.is_file():
            return JSONResponse({"ok": False, "error": f"Blend file not found: {blend_rel}"}, status_code=404)
        out_fp = _safe_ws_path(output_rel)
    except ValueError as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)

    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    script_fp = TMP_ROOT / f"export_{uuid.uuid4().hex[:8]}.py"
    export_py = f"""
import json, os
import bpy

OUT_PATH = {repr(str(out_fp))}
FMT = {repr(fmt)}
APPLY_MODS = {repr(apply_mods)}

os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
if FMT == "GLB":
    bpy.ops.export_scene.gltf(filepath=OUT_PATH, export_format="GLB", export_apply=APPLY_MODS)
elif FMT == "GLTF":
    bpy.ops.export_scene.gltf(filepath=OUT_PATH, export_format="GLTF_SEPARATE", export_apply=APPLY_MODS)
elif FMT == "FBX":
    bpy.ops.export_scene.fbx(filepath=OUT_PATH, use_mesh_modifiers=APPLY_MODS, path_mode="COPY", embed_textures=True)
elif FMT == "OBJ":
    bpy.ops.wm.obj_export(filepath=OUT_PATH, apply_modifiers=APPLY_MODS)
elif FMT == "STL":
    bpy.ops.wm.stl_export(filepath=OUT_PATH, apply_modifiers=APPLY_MODS)

meshes = [o for o in bpy.data.objects if o.type == "MESH"]
meta = {{
    "exported": OUT_PATH,
    "format": FMT,
    "size_bytes": os.path.getsize(OUT_PATH) if os.path.exists(OUT_PATH) else 0,
    "meshes": len(meshes),
    "vertices": sum(len(o.data.vertices) for o in meshes),
    "faces": sum(len(o.data.polygons) for o in meshes),
}}
print("__BLENDER_META__:" + json.dumps(meta, ensure_ascii=False))
"""
    try:
        script_fp.write_text(export_py, encoding="utf-8")
        res = _run_blender_cmd([str(blend_fp), "--python-exit-code", "1", "--python", str(script_fp)], timeout_sec=timeout_sec)
        meta = _extract_meta(res.stdout)
        return JSONResponse(
            {
                "ok": res.returncode == 0,
                "meta": meta,
                "stderr": res.stderr[-1500:],
            },
            status_code=200 if res.returncode == 0 else 422,
        )
    except subprocess.TimeoutExpired:
        return JSONResponse({"ok": False, "error": f"Export timed out after {timeout_sec}s"}, status_code=504)
    finally:
        script_fp.unlink(missing_ok=True)


app = Starlette(
    routes=[
        Route("/health", health, methods=["GET"]),
        Route("/run", run_script, methods=["POST"]),
        Route("/preview", preview_model, methods=["POST"]),
        Route("/export", export_model, methods=["POST"]),
    ]
)
