"""Junk scanner: read-only discovery of reclaimable space.

Each category names a set of directories whose *contents* are safe to remove.
The same ALLOWED_ROOTS table is the whitelist the cleaner enforces, so scanning
and deleting can never drift out of sync.
"""
from __future__ import annotations

import os

from .util import HOME, expand, human, path_size


# category key -> (label, description, list of directories whose contents clear)
CATEGORIES = {
    "user_cache": (
        "User Caches",
        "App caches in ~/Library/Caches. Rebuilt automatically as you use apps.",
        [HOME / "Library/Caches"],
    ),
    "user_logs": (
        "Logs",
        "Diagnostic logs in ~/Library/Logs. Safe to clear.",
        [HOME / "Library/Logs"],
    ),
    "trash": (
        "Trash",
        "Everything currently in the Trash.",
        [HOME / ".Trash"],
    ),
    "crash_reports": (
        "Crash & Diagnostic Reports",
        "Old crash logs and diagnostic reports.",
        [
            HOME / "Library/Logs/DiagnosticReports",
            HOME / "Library/Application Support/CrashReporter",
        ],
    ),
    "browser_cache": (
        "Browser Caches",
        "Cache (not history/passwords) for Safari, Chrome, Firefox, Edge, Brave.",
        [
            HOME / "Library/Caches/com.apple.Safari",
            HOME / "Library/Caches/Google/Chrome",
            HOME / "Library/Caches/com.google.Chrome",
            HOME / "Library/Caches/Firefox",
            HOME / "Library/Caches/Mozilla",
            HOME / "Library/Caches/com.microsoft.edgemac",
            HOME / "Library/Caches/BraveSoftware",
        ],
    ),
    "xcode": (
        "Xcode Junk",
        "DerivedData, old iOS device-support, and archives. Rebuilt on next build.",
        [
            HOME / "Library/Developer/Xcode/DerivedData",
            HOME / "Library/Developer/Xcode/iOS DeviceSupport",
            HOME / "Library/Developer/Xcode/watchOS DeviceSupport",
            HOME / "Library/Developer/CoreSimulator/Caches",
        ],
    ),
    "dev_cache": (
        "Developer Caches",
        "pip, npm, yarn, and generic ~/.cache download caches.",
        [
            HOME / "Library/Caches/pip",
            HOME / ".npm/_cacache",
            HOME / "Library/Caches/Yarn",
            HOME / ".cache",
        ],
    ),
    "app_updates": (
        "Downloaded App Updates",
        "Leftover installer/update packages caches.",
        [
            HOME / "Library/Caches/com.apple.appstore",
            HOME / "Library/Caches/com.apple.SoftwareUpdate",
        ],
    ),
    "ios_updates": (
        "iOS/iPadOS Software Updates",
        "Downloaded .ipsw update files — re-downloaded automatically if needed.",
        [
            HOME / "Library/iTunes/iPhone Software Updates",
            HOME / "Library/iTunes/iPad Software Updates",
            HOME / "Library/iTunes/Apple TV Software Updates",
        ],
    ),
    "mail_downloads": (
        "Mail Downloads",
        "Cached copies of attachments you've opened. Originals stay in your email.",
        [
            HOME / "Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
        ],
    ),
}


def _entries(dirs):
    """Return top-level items under each dir with individual sizes."""
    items = []
    for d in dirs:
        d = expand(d)
        if not d.exists() or not d.is_dir():
            continue
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            full = d / name
            size = path_size(full, max_seconds=4)
            if size > 0:
                items.append({"path": str(full), "size": size, "size_h": human(size)})
    return items


def scan(keys=None, with_items=False):
    """Scan requested categories (default: all). Returns list of category dicts."""
    keys = keys or list(CATEGORIES.keys())
    results = []
    for key in keys:
        if key not in CATEGORIES:
            continue
        label, desc, dirs = CATEGORIES[key]
        total = sum(path_size(d, max_seconds=6) for d in dirs if expand(d).exists())
        entry = {
            "key": key,
            "label": label,
            "description": desc,
            "size": total,
            "size_h": human(total),
            "roots": [str(expand(d)) for d in dirs],
        }
        if with_items:
            entry["items"] = _entries(dirs)
        results.append(entry)
    return results


def total_reclaimable(keys=None):
    return sum(c["size"] for c in scan(keys))
