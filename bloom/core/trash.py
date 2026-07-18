"""Move files to the Trash in batches — recoverable, never a hard delete.

Safety: only paths that resolve to inside the user's home folder are accepted,
and never the home folder itself or protected top-level user folders. Everything
goes through Finder so it lands in the Trash and can be put back.
"""
from __future__ import annotations

import os

from .util import HOME, expand, human, is_within, mounted_volumes, path_size, resolve


# Top-level locations we never delete wholesale.
_PROTECTED = {
    HOME, expand("~/Documents"), expand("~/Desktop"), expand("~/Downloads"),
    expand("~/Pictures"), expand("~/Movies"), expand("~/Music"), expand("~/Library"),
}

# Hard denylist: nothing under these absolute system paths is ever trashed,
# regardless of anything else (defense in depth).
_FORBIDDEN_PREFIXES = (
    "/System", "/Library", "/usr", "/bin", "/sbin", "/private", "/Applications",
    "/cores", "/opt", "/etc", "/var", "/Network", "/Volumes/Macintosh HD",
)


def allowed_roots():
    """Places whose files may be trashed: the home folder and genuine external
    writable volumes (never the boot volume — see util.mounted_volumes)."""
    return [HOME] + [expand(full) for _name, full in mounted_volumes()]


def _vet(paths):
    ok, rejected = [], []
    roots = allowed_roots()
    for p in paths:
        rp = resolve(p)
        real = str(rp)
        if not os.path.exists(p):
            rejected.append({"path": p, "reason": "not found"})
        elif real == "/" or any(real == pref or real.startswith(pref + "/") for pref in _FORBIDDEN_PREFIXES):
            rejected.append({"path": p, "reason": "protected system location"})
        elif os.path.ismount(real):
            rejected.append({"path": p, "reason": "is a drive root"})
        elif rp in _PROTECTED:
            rejected.append({"path": p, "reason": "protected folder"})
        elif not is_within(p, roots):
            rejected.append({"path": p, "reason": "outside home / mounted drives"})
        else:
            ok.append(p)
    return ok, rejected


def trash(paths, progress=None):
    """Move the given paths to the Trash. Returns a summary dict."""
    ok, rejected = _vet(list(paths or []))
    if not ok:
        return {"trashed": 0, "freed": 0, "freed_h": human(0), "rejected": rejected, "errors": []}

    freed = sum(path_size(p, max_seconds=3) for p in ok)
    errors = []
    trashed = 0

    # Finder's `delete` handles many items; chunk to keep the AppleScript sane.
    CHUNK = 100
    for i in range(0, len(ok), CHUNK):
        batch = ok[i:i + CHUNK]
        if progress:
            progress(i / len(ok), "Moving %d items to Trash…" % len(ok))
        items = ", ".join('POSIX file "%s"' % p.replace("\\", "\\\\").replace('"', '\\"') for p in batch)
        script = "tell application \"Finder\" to delete {%s}" % items
        from .util import run
        code, _out, err = run(["osascript", "-e", script], timeout=180)
        if code != 0:
            errors.append(err or "Finder refused a batch")
        else:
            trashed += len(batch)

    if progress:
        progress(1.0, "Done")
    if trashed > 0:
        try:
            from . import history

            history.record(
                "Moved to Trash", "%d item(s)" % trashed,
                freed=freed, recoverable=True, count=trashed,
            )
        except Exception:  # noqa: BLE001
            pass
    return {
        "trashed": trashed,
        "freed": freed,
        "freed_h": human(freed),
        "rejected": rejected,
        "errors": errors,
    }
