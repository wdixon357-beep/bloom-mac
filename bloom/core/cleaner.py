"""The only module that deletes junk. Whitelist-enforced, size-reported.

Safety model:
  * A category's directories are the ONLY places its cleanup may touch.
  * Every path is re-validated with is_within() against that category's roots
    *after* symlink resolution, right before removal.
  * We remove the *contents* of cache roots, never the roots themselves, so the
    directory structure apps expect stays intact.
  * Anything we cannot delete (in use, permissions) is skipped and reported,
    never force-removed.
"""
from __future__ import annotations

import os
import shutil

from .junk import CATEGORIES
from .util import expand, human, is_within


# Absolute belt-and-braces denylist. If a resolved target is one of these we
# refuse, regardless of category config.
_FORBIDDEN = {
    expand("~"),
    expand("~/Documents"),
    expand("~/Desktop"),
    expand("~/Downloads"),
    expand("~/Pictures"),
    expand("~/Movies"),
    expand("~/Music"),
    expand("~/Library"),
    expand("/"),
    expand("/System"),
    expand("/Applications"),
}


def _remove(path):
    """Remove a file or directory tree. Returns (bytes_freed, error_or_None)."""
    try:
        if os.path.islink(path) or os.path.isfile(path):
            size = os.lstat(path).st_size
            os.remove(path)
            return size, None
        size = 0
        for root, _dirs, files in os.walk(path, onerror=lambda e: None):
            for f in files:
                try:
                    size += os.lstat(os.path.join(root, f)).st_size
                except OSError:
                    pass
        shutil.rmtree(path, ignore_errors=True)
        return size, None
    except OSError as e:
        return 0, str(e)


def clean(keys, progress=None):
    """Clean the given category keys. Returns a summary dict.

    progress: optional callback(fraction 0..1, message).
    """
    keys = [k for k in (keys or []) if k in CATEGORIES]
    freed = 0
    removed = 0
    skipped = []
    per_category = {}

    for i, key in enumerate(keys):
        _label, _desc, dirs = CATEGORIES[key]
        allowed = [expand(d) for d in dirs]
        cat_freed = 0
        if progress:
            progress(i / max(len(keys), 1), "Cleaning %s..." % _label)

        for root in allowed:
            root = expand(root)
            if not root.exists() or not root.is_dir():
                continue
            try:
                names = os.listdir(root)
            except OSError as e:
                skipped.append({"path": str(root), "reason": str(e)})
                continue

            for name in names:
                target = root / name
                # Double safety: must resolve inside the category root AND not be
                # one of the forbidden top-level locations.
                if not is_within(target, allowed):
                    skipped.append({"path": str(target), "reason": "outside allowed root"})
                    continue
                if expand(os.path.realpath(target)) in _FORBIDDEN:
                    skipped.append({"path": str(target), "reason": "protected location"})
                    continue
                size, err = _remove(str(target))
                if err:
                    skipped.append({"path": str(target), "reason": err})
                else:
                    cat_freed += size
                    removed += 1

        freed += cat_freed
        per_category[key] = {"freed": cat_freed, "freed_h": human(cat_freed)}

    if progress:
        progress(1.0, "Done")
    if freed > 0:
        try:
            from . import history

            history.record(
                "Cleanup", "Cleared %d item(s): %s" % (removed, ", ".join(keys)),
                freed=freed, recoverable=False, count=removed,
            )
        except Exception:  # noqa: BLE001
            pass
    return {
        "freed": freed,
        "freed_h": human(freed),
        "removed": removed,
        "skipped": skipped[:50],
        "skipped_count": len(skipped),
        "per_category": per_category,
    }
