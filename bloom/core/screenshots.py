"""Screenshot finder.

Uses macOS's own Spotlight flag `kMDItemIsScreenCapture == 1`, which the system
stamps on every screenshot — so detection is certain, not name-guessing. Falls
back to name matching in the configured capture folder for anything Spotlight
hasn't indexed.
"""
from __future__ import annotations

import os
import time

from .util import HOME, expand, human, run


_NAME_HINTS = ("screenshot", "screen shot", "cleanshot", "scr-", "capto")
_IMG_EXTS = (".png", ".jpg", ".jpeg", ".heic", ".gif", ".tiff", ".pdf")


def capture_dir():
    """Where macOS currently saves screenshots (defaults to the Desktop)."""
    code, out, _ = run(["defaults", "read", "com.apple.screencapture", "location"])
    if code == 0 and out.strip():
        p = expand(out.strip())
        if p.exists():
            return p
    return HOME / "Desktop"


def _record(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not os.path.isfile(path):
        return None
    return {
        "path": path,
        "name": os.path.basename(path),
        "folder": os.path.dirname(path),
        "size": st.st_size,
        "size_h": human(st.st_size),
        "modified": int(st.st_mtime),
        "age_days": int((time.time() - st.st_mtime) / 86400),
    }


def find(progress=None):
    if progress:
        progress(0.2, "Asking Spotlight for screenshots…")
    found = {}

    # 1. Definitive: Spotlight's screen-capture flag.
    code, out, _ = run(["mdfind", "kMDItemIsScreenCapture == 1"], timeout=45)
    if code == 0:
        for line in out.splitlines():
            line = line.strip()
            if line and os.path.isfile(line):
                rec = _record(line)
                if rec:
                    found[line] = rec

    # 2. Fallback: name-matched images in the capture folder + Desktop.
    if progress:
        progress(0.7, "Checking capture folder…")
    for d in {capture_dir(), HOME / "Desktop", HOME / "Pictures" / "Screenshots"}:
        d = expand(d)
        if not d.exists():
            continue
        try:
            for name in os.listdir(d):
                low = name.lower()
                if low.endswith(_IMG_EXTS) and any(h in low for h in _NAME_HINTS):
                    full = str(d / name)
                    if full not in found:
                        rec = _record(full)
                        if rec:
                            found[full] = rec
        except OSError:
            continue

    items = sorted(found.values(), key=lambda r: r["size"], reverse=True)
    total = sum(r["size"] for r in items)
    if progress:
        progress(1.0, "Done")
    return {
        "items": items,
        "count": len(items),
        "total": total,
        "total_h": human(total),
        "capture_dir": str(capture_dir()),
    }
