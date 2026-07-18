"""One-click disk reclaim: gather every quick win, free the chosen ones.

Composes the existing guarded engines (junk categories + Trash) into a single
"Free up now" flow. Nothing here has its own delete logic — all removal goes
through cleaner.clean() and Finder's empty-trash, keeping the safety story in
one place.
"""
from __future__ import annotations

import shutil

from . import junk
from . import cleaner
from .util import HOME, human, path_size, run


def overview():
    """Disk gauge + every quick win with its current size."""
    du = shutil.disk_usage("/")
    cats = junk.scan()
    trash_size = path_size(HOME / ".Trash", max_seconds=6)

    wins = [
        {
            "key": c["key"],
            "label": c["label"],
            "description": c["description"],
            "size": c["size"],
            "size_h": c["size_h"],
            "kind": "junk",
        }
        for c in cats
        if c["key"] != "trash"  # trash gets its own dedicated entry below
    ]
    wins.append(
        {
            "key": "empty_trash",
            "label": "Empty Trash",
            "description": "Permanently empties the Trash on all volumes.",
            "size": trash_size,
            "size_h": human(trash_size),
            "kind": "trash",
        }
    )
    wins.sort(key=lambda w: w["size"], reverse=True)
    total = sum(w["size"] for w in wins)

    return {
        "disk": {
            "total": du.total,
            "used": du.used,
            "free": du.free,
            "percent": round(du.used / du.total * 100, 1) if du.total else 0,
            "total_h": human(du.total),
            "used_h": human(du.used),
            "free_h": human(du.free),
        },
        "wins": wins,
        "reclaimable": total,
        "reclaimable_h": human(total),
    }


def free(keys, empty_trash=False, progress=None):
    """Free the selected quick wins. Returns combined summary."""
    keys = [k for k in (keys or []) if k in junk.CATEGORIES and k != "trash"]
    freed = 0
    details = {}

    if keys:
        res = cleaner.clean(keys, progress=progress)
        freed += res["freed"]
        details["junk"] = res

    if empty_trash:
        if progress:
            progress(0.9, "Emptying Trash…")
        before = path_size(HOME / ".Trash", max_seconds=6)
        code, _o, err = run(
            ["osascript", "-e", 'tell application "Finder" to empty the trash'],
            timeout=300,
        )
        if code == 0:
            freed += before
            details["trash"] = {"freed": before, "freed_h": human(before)}
        else:
            details["trash"] = {"freed": 0, "error": (err or "Finder refused").strip()[:300]}

    if progress:
        progress(1.0, "Done")
    du = shutil.disk_usage("/")
    return {
        "freed": freed,
        "freed_h": human(freed),
        "disk_free_now": du.free,
        "disk_free_now_h": human(du.free),
        "details": details,
    }
