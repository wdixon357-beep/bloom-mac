"""Disk visualisation: what's taking up space, and large old files.

This is the DaisyDisk / "Space Lens" equivalent. Read-only. `du` does the heavy
lifting so it stays fast even on big folders.
"""
from __future__ import annotations

import os
import time

from .util import HOME, expand, human, run


def children(path=None, limit=40):
    """One level of a folder's contents, sorted by size (largest first)."""
    root = expand(path) if path else HOME
    if not root.exists() or not root.is_dir():
        return {"path": str(root), "children": [], "total": 0, "total_h": human(0)}

    # `du -d 1 -k` gives each immediate child's total in KB in one pass.
    code, out, _ = run(["du", "-d", "1", "-k", str(root)], timeout=90)
    kids = []
    total = 0
    if code == 0 and out:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 2:
                continue
            kb, p = parts
            if os.path.realpath(p) == os.path.realpath(str(root)):
                total = int(kb) * 1024
                continue
            try:
                size = int(kb) * 1024
            except ValueError:
                continue
            kids.append(
                {
                    "path": p,
                    "name": os.path.basename(p),
                    "size": size,
                    "size_h": human(size),
                    "is_dir": os.path.isdir(p),
                }
            )
    kids.sort(key=lambda k: k["size"], reverse=True)
    return {
        "path": str(root),
        "total": total,
        "total_h": human(total),
        "children": kids[:limit],
    }


def large_old(min_mb=200, older_than_days=90, limit=60):
    """Big files not modified recently — prime candidates for archival/deletion.

    Scans the home folder but skips Library (system-managed) to surface real user
    files: forgotten downloads, old disk images, video exports, and the like.
    """
    root = HOME
    min_bytes = int(min_mb) * 1024 * 1024
    cutoff = time.time() - int(older_than_days) * 86400
    results = []

    skip_dirs = {
        str(HOME / "Library"),
        str(HOME / ".Trash"),
    }
    for cur, dirs, files in os.walk(root, topdown=True, onerror=lambda e: None):
        # Prune noisy/system trees.
        dirs[:] = [
            d
            for d in dirs
            if os.path.join(cur, d) not in skip_dirs and not d.startswith(".")
        ]
        for f in files:
            full = os.path.join(cur, f)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if st.st_size >= min_bytes and st.st_mtime <= cutoff:
                results.append(
                    {
                        "path": full,
                        "name": f,
                        "size": st.st_size,
                        "size_h": human(st.st_size),
                        "modified": int(st.st_mtime),
                        "age_days": int((time.time() - st.st_mtime) / 86400),
                    }
                )
        if len(results) > 4000:  # safety cap on huge trees
            break
    results.sort(key=lambda r: r["size"], reverse=True)
    return results[:limit]
