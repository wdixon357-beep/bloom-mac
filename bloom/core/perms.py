"""Full Disk Access detection + settings deep-link.

macOS (TCC) blocks reading ~/Desktop, ~/Documents, ~/Downloads, the Photos
library, and Spotlight metadata for protected areas until the user grants an app
Full Disk Access. Without it, Bloom's scans come back empty. We detect the state
so the UI can guide the user instead of silently finding nothing.
"""
from __future__ import annotations

import os

from .util import run


def has_full_disk_access():
    """True if this process can read TCC-protected locations.

    Canonical probe: the TCC database itself is readable only with Full Disk
    Access. Fall back to trying to list the (protected) Desktop.
    """
    tcc = os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db")
    try:
        with open(tcc, "rb") as fh:
            fh.read(1)
        return True
    except PermissionError:
        return False
    except OSError:
        pass
    # Fallback: can we actually enumerate the Desktop?
    desktop = os.path.expanduser("~/Desktop")
    try:
        os.listdir(desktop)
        return True
    except PermissionError:
        return False
    except OSError:
        return True  # not a permission problem; assume ok


def status():
    return {"full_disk_access": has_full_disk_access()}


def open_settings():
    """Open the Full Disk Access pane in System Settings."""
    code, _o, _e = run([
        "open",
        "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
    ])
    return {"ok": code == 0}
