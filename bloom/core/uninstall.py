"""App uninstaller: remove an .app *and* the support files it scatters.

Dragging an app to the Trash leaves behind caches, preferences, and application
support folders. This finds those leftovers by bundle identifier and app name,
then moves everything to the Trash (recoverable) rather than hard-deleting.
"""
from __future__ import annotations

import os
import plistlib

from .util import HOME, expand, human, path_size, run


APP_DIRS = ["/Applications", str(HOME / "Applications")]

# Where third-party apps stash per-app data. We match by bundle id or app name.
LEFTOVER_DIRS = [
    HOME / "Library/Application Support",
    HOME / "Library/Caches",
    HOME / "Library/Preferences",
    HOME / "Library/Logs",
    HOME / "Library/Containers",
    HOME / "Library/Saved Application State",
    HOME / "Library/HTTPStorages",
    HOME / "Library/WebKit",
    HOME / "Library/LaunchAgents",
]


def _bundle_id(app_path):
    plist = os.path.join(app_path, "Contents", "Info.plist")
    try:
        with open(plist, "rb") as fh:
            data = plistlib.load(fh)
        return data.get("CFBundleIdentifier")
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None


def list_apps():
    """All installed .app bundles with size and bundle id."""
    apps = []
    for base in APP_DIRS:
        base = expand(base)
        if not base.exists():
            continue
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            if not name.endswith(".app"):
                continue
            full = base / name
            apps.append(
                {
                    "name": name[:-4],
                    "path": str(full),
                    "bundle_id": _bundle_id(str(full)),
                    "size": path_size(full, max_seconds=5),
                }
            )
    for a in apps:
        a["size_h"] = human(a["size"])
    apps.sort(key=lambda a: a["name"].lower())
    return apps


def find_leftovers(app_path, bundle_id=None):
    """Locate support files belonging to an app. Read-only."""
    name = os.path.basename(app_path)
    if name.endswith(".app"):
        name = name[:-4]
    bundle_id = bundle_id or _bundle_id(app_path)

    needles = set()
    if bundle_id:
        needles.add(bundle_id.lower())
    needles.add(name.lower())

    found = []
    for d in LEFTOVER_DIRS:
        d = expand(d)
        if not d.exists():
            continue
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for entry in entries:
            low = entry.lower()
            if any(n in low for n in needles if len(n) >= 3):
                full = d / entry
                sz = path_size(full, max_seconds=3)
                found.append({"path": str(full), "size": sz, "size_h": human(sz)})
    return found


def uninstall(app_path, bundle_id=None, include_app=True):
    """Move the app and its leftovers to the Trash via Finder.

    Using Finder keeps everything recoverable — nothing is unrecoverably deleted.
    """
    targets = []
    if include_app and os.path.exists(app_path):
        targets.append(app_path)
    targets.extend(item["path"] for item in find_leftovers(app_path, bundle_id))

    if not targets:
        return {"trashed": [], "errors": [], "freed": 0, "freed_h": human(0)}

    freed = sum(path_size(t, max_seconds=4) for t in targets)

    # Build one AppleScript that trashes every POSIX path.
    items = ", ".join('POSIX file "%s"' % t.replace('"', '\\"') for t in targets)
    script = 'tell application "Finder" to delete {%s}' % items
    code, _out, err = run(["osascript", "-e", script], timeout=120)

    if code != 0:
        return {"trashed": [], "errors": [err or "Finder refused"], "freed": 0, "freed_h": human(0)}
    try:
        from . import history

        app_name = os.path.basename(app_path)
        if app_name.endswith(".app"):
            app_name = app_name[:-4]
        history.record(
            "Uninstalled app", "%s (+%d support files)" % (app_name, len(targets) - 1),
            freed=freed, recoverable=True, count=len(targets),
        )
    except Exception:  # noqa: BLE001
        pass
    return {
        "trashed": targets,
        "errors": [],
        "freed": freed,
        "freed_h": human(freed),
    }
