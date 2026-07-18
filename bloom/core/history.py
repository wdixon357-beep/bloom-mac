"""Activity log — a transparent record of everything Bloom changes.

Every destructive action appends one JSON line to ~/Bloom/activity.log. The UI
reads it back so you can always see exactly what Bloom did, when, and how much
it freed — and whether it went to the Trash (recoverable) or was cleared.
"""
from __future__ import annotations

import json
import os
import threading
import time

from .util import HOME, human

_PATH = HOME / "Bloom" / "activity.log"
_lock = threading.Lock()
_MAX_LINES = 500  # keep the log bounded


def record(action, detail="", freed=0, recoverable=False, count=None):
    """Append an activity entry. `ts` is epoch seconds (formatted client-side)."""
    entry = {
        "ts": int(time.time()),
        "action": action,
        "detail": detail,
        "freed": int(freed or 0),
        "freed_h": human(freed or 0),
        "recoverable": bool(recoverable),
    }
    if count is not None:
        entry["count"] = count
    line = json.dumps(entry)
    with _lock:
        try:
            os.makedirs(os.path.dirname(str(_PATH)), exist_ok=True)
            with open(_PATH, "a") as fh:
                fh.write(line + "\n")
            _trim()
        except OSError:
            pass
    return entry


def _trim():
    try:
        with open(_PATH) as fh:
            lines = fh.readlines()
        if len(lines) > _MAX_LINES:
            with open(_PATH, "w") as fh:
                fh.writelines(lines[-_MAX_LINES:])
    except OSError:
        pass


def entries(limit=200):
    out = []
    try:
        with open(_PATH) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
    except OSError:
        return []
    out.reverse()  # newest first
    return out[:limit]


def summary():
    all_e = entries(limit=_MAX_LINES)
    return {
        "count": len(all_e),
        "total_freed": sum(e.get("freed", 0) for e in all_e),
        "total_freed_h": human(sum(e.get("freed", 0) for e in all_e)),
    }
