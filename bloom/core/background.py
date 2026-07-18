"""Background-item manager: disable/re-enable user login items (LaunchAgents).

Safety rules:
  * USER-scope agents only (~/Library/LaunchAgents). System and /Library agents
    are shown by the Security scan but never touched here — those need an admin
    and are often load-bearing.
  * Disabling = bootout + MOVE the plist to ~/Bloom/DisabledAgents (reversible,
    nothing deleted). Re-enabling moves it back and bootstraps it.
  * Bloom's own agent and Apple's are refused.
"""
from __future__ import annotations

import os
import plistlib
import shutil

from .util import HOME, human, run

AGENT_DIR = HOME / "Library/LaunchAgents"
DISABLED_DIR = HOME / "Bloom/DisabledAgents"

_PROTECTED_LABELS = {"com.bloom.app"}
_PROTECTED_PREFIXES = ("com.apple.",)


def _label_of(plist_path):
    try:
        with open(plist_path, "rb") as fh:
            return plistlib.load(fh).get("Label") or os.path.basename(plist_path)[:-6]
    except Exception:  # noqa: BLE001
        return os.path.basename(str(plist_path)).replace(".plist", "")


def _uid():
    return os.getuid()


def _protected(name, label):
    l = (label or "").lower()
    n = (name or "").lower()
    if label in _PROTECTED_LABELS or n.replace(".plist", "") in _PROTECTED_LABELS:
        return True
    return any(l.startswith(p) or n.startswith(p) for p in _PROTECTED_PREFIXES)


def list_disabled():
    items = []
    d = DISABLED_DIR
    if d.exists():
        for f in sorted(os.listdir(d)):
            if f.endswith(".plist"):
                items.append({"name": f, "label": _label_of(d / f), "path": str(d / f)})
    return items


def disable(name):
    """Disable a user launch agent by plist filename. Reversible."""
    name = os.path.basename(name or "")
    if not name.endswith(".plist"):
        return {"ok": False, "error": "bad name"}
    src = AGENT_DIR / name
    if not src.exists():
        return {"ok": False, "error": "not found in ~/Library/LaunchAgents"}
    label = _label_of(src)
    if _protected(name, label):
        return {"ok": False, "error": "refused: protected item (%s)" % label}

    os.makedirs(str(DISABLED_DIR), exist_ok=True)
    # Stop it (ignore errors — it may not be loaded), then move it out.
    run(["launchctl", "bootout", "gui/%d/%s" % (_uid(), label)], timeout=15)
    dst = DISABLED_DIR / name
    try:
        shutil.move(str(src), str(dst))
    except OSError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "label": label, "moved_to": str(dst)}


def enable(name):
    """Re-enable a previously disabled agent."""
    name = os.path.basename(name or "")
    src = DISABLED_DIR / name
    if not src.exists():
        return {"ok": False, "error": "not found in DisabledAgents"}
    dst = AGENT_DIR / name
    try:
        shutil.move(str(src), str(dst))
    except OSError as e:
        return {"ok": False, "error": str(e)}
    code, _o, err = run(
        ["launchctl", "bootstrap", "gui/%d" % _uid(), str(dst)], timeout=15
    )
    # Bootstrap can fail benignly (e.g. runs only at login); the move is what matters.
    return {"ok": True, "label": _label_of(dst), "bootstrapped": code == 0}
