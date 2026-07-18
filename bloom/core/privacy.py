"""Privacy cleaner: browser cookies, history, caches, and recent-items lists.

Honesty & safety rules:
  * Paths are OUR OWN whitelist per browser — the API only accepts browser and
    item KEYS, never paths, so nothing outside this table can ever be touched.
  * A browser's data is only cleared while that browser is NOT running
    (clearing live databases corrupts them). We offer to quit it first.
  * Clearing cookies signs you out of websites — the UI must say so plainly.
"""
from __future__ import annotations

import os
import shutil

from .util import HOME, expand, human, path_size, run


# browser key -> display name, process names, and item->paths whitelist
BROWSERS = {
    "safari": {
        "label": "Safari",
        "processes": ["Safari"],
        "items": {
            "cookies": [
                HOME / "Library/Cookies/Cookies.binarycookies",
                HOME / "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
            ],
            "history": [
                HOME / "Library/Safari/History.db",
                HOME / "Library/Safari/History.db-wal",
                HOME / "Library/Safari/History.db-shm",
                HOME / "Library/Safari/RecentlyClosedTabs.plist",
            ],
            "cache": [
                HOME / "Library/Caches/com.apple.Safari",
                HOME / "Library/Containers/com.apple.Safari/Data/Library/Caches",
            ],
        },
    },
    "chrome": {
        "label": "Google Chrome",
        "processes": ["Google Chrome"],
        "items": {
            "cookies": [
                HOME / "Library/Application Support/Google/Chrome/Default/Cookies",
                HOME / "Library/Application Support/Google/Chrome/Default/Cookies-journal",
            ],
            "history": [
                HOME / "Library/Application Support/Google/Chrome/Default/History",
                HOME / "Library/Application Support/Google/Chrome/Default/History-journal",
                HOME / "Library/Application Support/Google/Chrome/Default/Visited Links",
            ],
            "cache": [
                HOME / "Library/Caches/Google/Chrome",
                HOME / "Library/Caches/com.google.Chrome",
            ],
        },
    },
    "edge": {
        "label": "Microsoft Edge",
        "processes": ["Microsoft Edge"],
        "items": {
            "cookies": [
                HOME / "Library/Application Support/Microsoft Edge/Default/Cookies",
                HOME / "Library/Application Support/Microsoft Edge/Default/Cookies-journal",
            ],
            "history": [
                HOME / "Library/Application Support/Microsoft Edge/Default/History",
                HOME / "Library/Application Support/Microsoft Edge/Default/History-journal",
            ],
            "cache": [HOME / "Library/Caches/com.microsoft.edgemac"],
        },
    },
    "brave": {
        "label": "Brave",
        "processes": ["Brave Browser"],
        "items": {
            "cookies": [
                HOME / "Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
                HOME / "Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies-journal",
            ],
            "history": [
                HOME / "Library/Application Support/BraveSoftware/Brave-Browser/Default/History",
                HOME / "Library/Application Support/BraveSoftware/Brave-Browser/Default/History-journal",
            ],
            "cache": [HOME / "Library/Caches/BraveSoftware"],
        },
    },
    "firefox": {
        "label": "Firefox",
        "processes": ["firefox"],
        "items": {
            "cookies": [HOME / "Library/Application Support/Firefox/Profiles/*/cookies.sqlite"],
            "history": [HOME / "Library/Application Support/Firefox/Profiles/*/places.sqlite"],
            "cache": [HOME / "Library/Caches/Firefox", HOME / "Library/Caches/Mozilla"],
        },
    },
}

ITEM_LABELS = {
    "cookies": ("Cookies", "Signs you out of websites; clears trackers."),
    "history": ("Browsing History", "Visited pages and recently closed tabs."),
    "cache": ("Cache", "Site files; pages reload fresh."),
}

# Recent-items lists macOS keeps for Finder / apps / servers.
RECENTS_DIR = HOME / "Library/Application Support/com.apple.sharedfilelist"
RECENTS_FILES = [
    "com.apple.LSSharedFileList.RecentDocuments.sfl3",
    "com.apple.LSSharedFileList.RecentApplications.sfl3",
    "com.apple.LSSharedFileList.RecentHosts.sfl3",
    "com.apple.LSSharedFileList.RecentServers.sfl3",
]


def _glob(paths):
    """Expand any glob patterns in a path list to real existing paths."""
    import glob as _g

    out = []
    for p in paths:
        p = str(expand(p))
        if "*" in p:
            out.extend(_g.glob(p))
        elif os.path.exists(p):
            out.append(p)
    return out


def _installed(key):
    conf = BROWSERS[key]
    if key == "safari":
        return True  # always present on macOS
    return any(_glob(list(conf["items"]["cookies"])) + _glob(list(conf["items"]["cache"])))


def is_running(key):
    conf = BROWSERS.get(key)
    if not conf:
        return False
    for name in conf["processes"]:
        code, out, _ = run(["pgrep", "-x", name], timeout=5)
        if code == 0 and out.strip():
            return True
    return False


def overview():
    """Per-browser sizes for each clearable item, plus recent-items lists."""
    browsers = []
    for key, conf in BROWSERS.items():
        if not _installed(key):
            continue
        items = []
        for ikey, paths in conf["items"].items():
            real = _glob(paths)
            size = sum(path_size(p, max_seconds=4) for p in real)
            label, desc = ITEM_LABELS[ikey]
            items.append({
                "key": ikey, "label": label, "description": desc,
                "size": size, "size_h": human(size),
            })
        browsers.append({
            "key": key,
            "label": conf["label"],
            "running": is_running(key),
            "items": items,
            "total": sum(i["size"] for i in items),
        })
    browsers.sort(key=lambda b: b["total"], reverse=True)

    rec_paths = [RECENTS_DIR / f for f in RECENTS_FILES if (RECENTS_DIR / f).exists()]
    rec_size = sum(path_size(p, max_seconds=2) for p in rec_paths)
    return {
        "browsers": browsers,
        "recents": {"size": rec_size, "size_h": human(rec_size), "count": len(rec_paths)},
    }


def quit_browser(key):
    conf = BROWSERS.get(key)
    if not conf:
        return {"ok": False, "error": "unknown browser"}
    app = conf["label"] if key != "firefox" else "Firefox"
    code, _o, err = run(
        ["osascript", "-e", 'tell application "%s" to quit' % app], timeout=30
    )
    return {"ok": code == 0, "error": (err or "").strip()[:200]}


def clear(browser, item_keys, progress=None):
    """Clear the chosen items for one browser. Refuses while it's running."""
    conf = BROWSERS.get(browser)
    if not conf:
        return {"ok": False, "error": "unknown browser", "freed": 0, "freed_h": "0 B"}
    if is_running(browser):
        return {
            "ok": False,
            "error": "%s is running — quit it first so its data isn't corrupted."
            % conf["label"],
            "freed": 0, "freed_h": "0 B",
        }
    freed = 0
    errors = []
    keys = [k for k in (item_keys or []) if k in conf["items"]]
    for i, ikey in enumerate(keys):
        if progress:
            progress(i / max(len(keys), 1), "Clearing %s %s…" % (conf["label"], ikey))
        for p in _glob(conf["items"][ikey]):
            size = path_size(p, max_seconds=4)
            try:
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.remove(p)
                freed += size
            except OSError as e:
                errors.append("%s: %s" % (os.path.basename(p), e))
    if progress:
        progress(1.0, "Done")
    if freed > 0:
        try:
            from . import history

            history.record(
                "Privacy cleared", "%s: %s" % (conf["label"], ", ".join(keys)),
                freed=freed, recoverable=False,
            )
        except Exception:  # noqa: BLE001
            pass
    return {"ok": True, "freed": freed, "freed_h": human(freed), "errors": errors[:10]}


def clear_recents():
    freed = 0
    for f in RECENTS_FILES:
        p = RECENTS_DIR / f
        if p.exists():
            try:
                freed += path_size(p, max_seconds=2)
                os.remove(str(p))
            except OSError:
                pass
    return {"ok": True, "freed": freed, "freed_h": human(freed)}
