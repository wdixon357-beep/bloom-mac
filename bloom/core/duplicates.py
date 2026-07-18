"""Duplicate finder — byte-for-byte identical files (and photos).

"Without a doubt" means content-identical: same size, same partial hash, same
full hash. We never flag two *different* files as duplicates. Near-duplicates
(re-encoded / resized photos) are intentionally NOT matched here — only exact
copies, so deleting is always safe.

Speed: files are grouped by size first (cheap), then a 64 KB partial hash, then
a full hash only for the survivors. Most files never get fully read.
"""
from __future__ import annotations

import hashlib
import os

from .util import HOME, expand, human, mounted_volumes


IMAGE_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".heic", ".heif", ".tiff", ".tif",
    ".bmp", ".webp", ".raw", ".cr2", ".nef", ".arw", ".dng", ".orf", ".rw2",
}

DEFAULT_FILE_ROOTS = [HOME / "Downloads", HOME / "Desktop", HOME / "Documents"]
DEFAULT_PHOTO_ROOTS = [
    HOME / "Pictures", HOME / "Downloads", HOME / "Desktop",
    HOME / "Documents", HOME / "Movies",
]

# Never descend into these — managed packages/system trees where deleting a
# "duplicate" would corrupt an app library.
_SKIP_DIRS = {".Trash", "Library", "node_modules", ".git", ".venv", "__pycache__"}
_SKIP_SUFFIXES = (".photoslibrary", ".app", ".fcpbundle", ".imovielibrary", ".tvlibrary", ".aplibrary")

_MAX_FILES = 200_000  # safety cap


def suggested_roots():
    """Scan-scope presets for the UI: common folders, whole home, and any
    mounted volume (so external drives are one click away)."""
    presets = [
        {"label": "Common folders (Downloads, Desktop, Documents)",
         "roots": [str(HOME / "Downloads"), str(HOME / "Desktop"), str(HOME / "Documents")]},
        {"label": "Pictures + common folders",
         "roots": [str(r) for r in DEFAULT_PHOTO_ROOTS]},
        {"label": "Entire Home folder", "roots": [str(HOME)]},
    ]
    for name, full in mounted_volumes():
        presets.append({"label": "Drive: " + name, "roots": [full]})
    return presets


def _iter_files(roots, exts):
    seen = 0
    for root in roots:
        root = expand(root)
        if not root.exists() or not root.is_dir():
            continue
        for cur, dirs, files in os.walk(root, topdown=True, onerror=lambda e: None):
            dirs[:] = [
                d for d in dirs
                if d not in _SKIP_DIRS
                and not d.startswith(".")
                and not d.lower().endswith(_SKIP_SUFFIXES)
            ]
            for f in files:
                if f.startswith("."):
                    continue
                if exts is not None:
                    if os.path.splitext(f)[1].lower() not in exts:
                        continue
                full = os.path.join(cur, f)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not os.path.isfile(full) or st.st_size == 0:
                    continue
                yield full, st.st_size, st.st_mtime
                seen += 1
                if seen >= _MAX_FILES:
                    return


def _hash(path, limit=None):
    h = hashlib.blake2b(digest_size=16)
    try:
        with open(path, "rb") as fh:
            if limit:
                h.update(fh.read(limit))
            else:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def scan(kind="files", roots=None, progress=None):
    """Find groups of byte-identical files. kind: 'files' or 'photos'."""
    exts = IMAGE_EXTS if kind == "photos" else None
    if roots:
        roots = [expand(r) for r in roots]
    else:
        roots = DEFAULT_PHOTO_ROOTS if kind == "photos" else DEFAULT_FILE_ROOTS

    if progress:
        progress(0.02, "Cataloguing files…")
    by_size = {}
    for full, size, mtime in _iter_files(roots, exts):
        by_size.setdefault(size, []).append((full, mtime))

    candidates = {s: v for s, v in by_size.items() if len(v) > 1}
    total = sum(len(v) for v in candidates.values()) or 1
    done = 0
    groups = []

    for size, items in candidates.items():
        by_partial = {}
        for full, mtime in items:
            ph = _hash(full, limit=65536)
            done += 1
            if ph is not None:
                by_partial.setdefault(ph, []).append((full, mtime))
            if progress and done % 25 == 0:
                progress(min(0.05 + 0.9 * done / total, 0.97), "Comparing %d/%d…" % (done, total))

        for part_group in by_partial.values():
            if len(part_group) < 2:
                continue
            by_full = {}
            for full, mtime in part_group:
                fh = _hash(full)  # full-file hash: certainty
                if fh is not None:
                    by_full.setdefault(fh, []).append((full, mtime))
            for fh, dupes in by_full.items():
                if len(dupes) < 2:
                    continue
                dupes.sort(key=lambda x: x[1])  # oldest first = the keeper
                files = [
                    {
                        "path": p,
                        "name": os.path.basename(p),
                        "folder": os.path.dirname(p),
                        "modified": int(m),
                        "size": size,
                        "size_h": human(size),
                    }
                    for p, m in dupes
                ]
                reclaim = size * (len(files) - 1)
                groups.append({
                    "id": fh,
                    "size": size,
                    "size_h": human(size),
                    "count": len(files),
                    "reclaimable": reclaim,
                    "reclaimable_h": human(reclaim),
                    "keep": 0,
                    "files": files,
                })

    groups.sort(key=lambda g: g["reclaimable"], reverse=True)
    total_reclaim = sum(g["reclaimable"] for g in groups)
    dup_count = sum(g["count"] - 1 for g in groups)
    if progress:
        progress(1.0, "Done")
    return {
        "kind": kind,
        "groups": groups,
        "group_count": len(groups),
        "duplicate_count": dup_count,
        "reclaimable": total_reclaim,
        "reclaimable_h": human(total_reclaim),
        "roots": [str(r) for r in roots],
    }
