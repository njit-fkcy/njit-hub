#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""为已有 YSM 模型回填真实 3D 效果预览图（调用 hub.render_dir_previews）。

用法：python3 render_previews.py [--only <model_id> ...] [--limit N] [--force] [--dry-run]
"""
import argparse
import glob
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE not in sys.path:
    sys.path.insert(0, BASE)
import hub  # noqa: E402

FILES_YSM = os.path.join(hub.FILES_DIR, "ysm")
PREVIEW_DIR = os.path.join(FILES_YSM, "preview")


def extract_ysm(path, work):
    in_dir = os.path.join(work, "in")
    out_dir = os.path.join(work, "out")
    os.makedirs(in_dir)
    os.makedirs(out_dir)
    shutil.copyfile(path, os.path.join(in_dir, "model.ysm"))
    proc = subprocess.run(
        [hub.YSMP_BIN, "-i", in_dir, "-o", out_dir, "-j", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=hub.YSMP_TIMEOUT,
    )
    if proc.returncode != 0:
        raise RuntimeError("ysmp rc=%s: %s" % (proc.returncode, (proc.stdout or b"")[-200:]))
    return out_dir


def extract_zip(path, work):
    base_abs = os.path.abspath(work)
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            nm = info.filename.replace("\\", "/")
            while nm.startswith("./"):
                nm = nm[2:]
            if not nm or nm.endswith("/") or nm.startswith("/") or ".." in nm.split("/"):
                continue
            dest = os.path.normpath(os.path.join(base_abs, nm))
            if not dest.startswith(base_abs + os.sep):
                continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with zf.open(info) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return work


def preview_names(row):
    return [x.strip() for x in str(row["preview"] or "").split(",") if x.strip()]


def is_rendered(model_id, names):
    if len(names) != len(hub.YSM_RENDER_VIEWS):
        return False
    for i, name in enumerate(names):
        if name != "%s_%d.png" % (model_id, i):
            return False
    path = os.path.join(PREVIEW_DIR, names[0])
    if not os.path.isfile(path):
        return False
    try:
        from PIL import Image
        with Image.open(path) as im:
            return im.size == (hub.YSM_RENDER_WIDTH, hub.YSM_RENDER_HEIGHT)
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--force", action="store_true", help="已渲染过的也重新渲染")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    conn = sqlite3.connect(hub.DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, format, preview FROM ysm_models WHERE status='active' ORDER BY id"
    ).fetchall()
    conn.close()

    todo = []
    for row in rows:
        if args.only and row["id"] not in args.only:
            continue
        if not args.force and is_rendered(row["id"], preview_names(row)):
            continue
        todo.append(row)
    if args.limit > 0:
        todo = todo[:args.limit]

    updated = 0
    failed = []
    total = len(todo)
    for idx, row in enumerate(todo, 1):
        model_id = row["id"]
        fmt = (row["format"] or "zip").lower()
        path = os.path.join(FILES_YSM, model_id + "." + fmt)
        if not os.path.isfile(path):
            failed.append((model_id, "file missing"))
            print("[%d/%d] %s FAILED: file missing" % (idx, total, model_id), flush=True)
            continue
        if args.dry_run:
            print("[%d/%d] would render %s (%s)" % (idx, total, model_id, fmt), flush=True)
            continue
        tmp_root = os.path.join(FILES_YSM, ".tmp")
        os.makedirs(tmp_root, exist_ok=True)
        work = tempfile.mkdtemp(prefix="preview-", dir=tmp_root)
        t0 = time.time()
        try:
            root = extract_ysm(path, work) if fmt == "ysm" else extract_zip(path, work)
            previews = hub.render_dir_previews(root)
            if not previews:
                raise RuntimeError("render returned empty")
            os.makedirs(PREVIEW_DIR, exist_ok=True)
            for old in glob.glob(os.path.join(PREVIEW_DIR, model_id + "_*")):
                os.remove(old)
            new_names = []
            for i, (pbytes, pext) in enumerate(previews):
                pname = "%s_%d%s" % (model_id, i, pext or ".png")
                with open(os.path.join(PREVIEW_DIR, pname), "wb") as handle:
                    handle.write(pbytes)
                new_names.append(pname)
            with sqlite3.connect(hub.DB_PATH, timeout=15) as wconn:
                wconn.execute(
                    "UPDATE ysm_models SET preview=?, updated_at=? WHERE id=?",
                    (",".join(new_names), hub.now_iso(), model_id),
                )
            updated += 1
            print("[%d/%d] %s (%s) ok %.1fs %d views" % (idx, total, model_id, fmt, time.time() - t0, len(new_names)), flush=True)
        except Exception as exc:
            failed.append((model_id, str(exc)[:200]))
            print("[%d/%d] %s (%s) FAILED: %s" % (idx, total, model_id, fmt, exc), flush=True)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print("done: rendered=%d failed=%d" % (updated, len(failed)), flush=True)
    for model_id, err in failed:
        print("  FAILED %s: %s" % (model_id, err))


if __name__ == "__main__":
    main()
