"""Maintenance scripts: the OnyX-style tune-up tasks.

Some of these need admin rights; those are run through osascript so macOS shows
its own authentication dialog. We never touch a password.
"""
from __future__ import annotations

from .util import run


# key -> (label, description, needs_admin, command list)
TASKS = {
    "flush_dns": (
        "Flush DNS Cache",
        "Clears the DNS resolver cache — fixes stale/again-not-loading sites.",
        True,
        ["dscacheutil -flushcache; killall -HUP mDNSResponder"],
    ),
    "free_ram": (
        "Free Inactive Memory",
        "Runs `purge` to release inactive memory back to the system.",
        True,
        ["purge"],
    ),
    "maintenance_scripts": (
        "Run macOS Maintenance Scripts",
        "Runs the daily/weekly/monthly periodic scripts that rotate logs & tidy temp files.",
        True,
        ["periodic daily weekly monthly"],
    ),
    "spotlight_reindex": (
        "Rebuild Spotlight Index",
        "Erases and rebuilds the Spotlight index for the boot volume.",
        True,
        ["mdutil -E /"],
    ),
    "rebuild_launchservices": (
        "Rebuild Launch Services",
        "Fixes duplicate/garbled 'Open With' entries in Finder.",
        False,
        [
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
            "LaunchServices.framework/Support/lsregister -kill -r -domain local "
            "-domain system -domain user"
        ],
    ),
    "empty_trash": (
        "Empty Trash",
        "Empties the Trash for all mounted volumes.",
        False,
        ['osascript -e \'tell application "Finder" to empty the trash\''],
    ),
}


def run_task(key):
    if key not in TASKS:
        return {"ok": False, "error": "unknown task"}
    label, _desc, admin, cmd = TASKS[key]
    code, out, err = run(cmd[0], timeout=300, admin=admin)
    ok = code == 0
    return {
        "ok": ok,
        "task": key,
        "label": label,
        "output": (out or "").strip()[-2000:],
        "error": ("" if ok else (err or "exit %d" % code)).strip()[-2000:],
    }


def list_tasks():
    return [
        {"key": k, "label": v[0], "description": v[1], "admin": v[2]}
        for k, v in TASKS.items()
    ]
