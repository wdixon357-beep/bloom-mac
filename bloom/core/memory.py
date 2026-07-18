"""Real-time memory: live breakdown, pressure, top consumers, and safe actions.

Freeing strategy (honest): macOS manages RAM aggressively on its own — "used"
isn't "wasted". What actually helps when pressure is high:
  * quitting the real memory hogs (top of the process list), and
  * `purge` to drop the file cache + inactive pages after heavy workloads.
Both are offered here; nothing is ever killed without an explicit request, and
system-critical processes are refused outright.
"""
from __future__ import annotations

import os
import re
import signal

from .util import human, run


# Processes we refuse to quit no matter what — killing these logs you out or
# wedges the machine.
_NEVER_KILL = {
    "launchd", "kernel_task", "WindowServer", "loginwindow", "logind",
    "watchdogd", "securityd", "opendirectoryd", "coreduetd", "powerd",
    "Finder", "Dock", "SystemUIServer", "ControlCenter", "NotificationCenter",
    "bloom-python", "Python",  # ourselves / our runtime
}


def _vm_stat():
    code, out, _ = run(["vm_stat"])
    page = 16384
    stats = {}
    if code == 0:
        m = re.search(r"page size of (\d+) bytes", out)
        if m:
            page = int(m.group(1))
        for line in out.splitlines():
            m = re.match(r"\"?([\w -]+?)\"?:\s+([\d.]+)\.", line)
            if m:
                stats[m.group(1).strip()] = int(float(m.group(2)))
    return page, stats


def stats():
    """Live memory snapshot with a human-friendly breakdown."""
    code, out, _ = run(["sysctl", "-n", "hw.memsize"])
    total = int(out.strip()) if code == 0 and out.strip().isdigit() else 0

    page, vm = _vm_stat()
    b = lambda key: vm.get(key, 0) * page  # noqa: E731

    wired = b("Pages wired down")
    active = b("Pages active")
    compressed = b("Pages occupied by compressor")
    speculative = b("Pages speculative")
    purgeable = b("Pages purgeable")
    file_backed = b("File-backed pages")
    anonymous = b("Anonymous pages")
    free = b("Pages free")

    app = max(anonymous - purgeable, 0)
    used = active + wired + compressed
    cached = file_backed + purgeable

    # Memory pressure level: 1 normal / 2 warning / 4 critical.
    code, out, _ = run(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"])
    level = int(out.strip()) if code == 0 and out.strip().isdigit() else 1
    pressure = {1: "normal", 2: "warning", 4: "critical"}.get(level, "normal")

    # Swap usage.
    code, out, _ = run(["sysctl", "-n", "vm.swapusage"])
    swap_used = swap_total = 0.0
    if code == 0:
        m = re.search(r"total = ([\d.]+)M.*used = ([\d.]+)M", out)
        if m:
            swap_total = float(m.group(1)) * 1024 * 1024
            swap_used = float(m.group(2)) * 1024 * 1024

    return {
        "total": total,
        "total_h": human(total),
        "used": used,
        "used_h": human(used),
        "percent": round(used / total * 100, 1) if total else 0,
        "free": max(total - used, 0),
        "free_h": human(max(total - used, 0)),
        "pressure": pressure,
        "breakdown": [
            {"key": "app", "label": "App Memory", "bytes": app, "h": human(app)},
            {"key": "wired", "label": "Wired (system)", "bytes": wired, "h": human(wired)},
            {"key": "compressed", "label": "Compressed", "bytes": compressed, "h": human(compressed)},
            {"key": "cached", "label": "Cached files (reclaimable)", "bytes": cached, "h": human(cached)},
            {"key": "free", "label": "Free", "bytes": free + speculative, "h": human(free + speculative)},
        ],
        "swap": {"total": swap_total, "used": swap_used, "used_h": human(swap_used), "total_h": human(swap_total)},
    }


def top_processes(limit=14):
    """Biggest memory consumers, flagged by whether we may quit them."""
    # -m sorts by memory; rss is in KB.
    code, out, _ = run(["ps", "axm", "-o", "pid=,rss=,user=,ucomm="], timeout=10)
    if code != 0:
        return []
    me = os.environ.get("USER") or ""
    uid_user = me
    procs = []
    self_pid = os.getpid()
    for line in out.splitlines()[: limit * 3]:
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        pid_s, rss_s, user, name = parts
        try:
            pid, rss = int(pid_s), int(rss_s) * 1024
        except ValueError:
            continue
        if rss <= 0:
            continue
        base = os.path.basename(name)
        killable = (
            user == uid_user
            and pid not in (0, 1, self_pid)
            and base not in _NEVER_KILL
        )
        procs.append(
            {
                "pid": pid,
                "name": base,
                "user": user,
                "rss": rss,
                "rss_h": human(rss),
                "killable": killable,
            }
        )
        if len(procs) >= limit:
            break
    return procs


def quit_process(pid):
    """Politely quit (SIGTERM) a user-owned, non-critical process."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {"ok": False, "error": "bad pid"}
    if pid <= 1 or pid == os.getpid():
        return {"ok": False, "error": "refused: protected pid"}

    # Re-verify ownership + name at kill time (not just from the earlier list).
    code, out, _ = run(["ps", "-o", "user=,ucomm=", "-p", str(pid)], timeout=5)
    if code != 0 or not out.strip():
        return {"ok": False, "error": "no such process"}
    parts = out.split(None, 1)
    user = parts[0]
    name = os.path.basename(parts[1].strip()) if len(parts) > 1 else ""
    if user != (os.environ.get("USER") or ""):
        return {"ok": False, "error": "refused: not your process"}
    if name in _NEVER_KILL:
        return {"ok": False, "error": "refused: system-critical (%s)" % name}
    try:
        os.kill(pid, signal.SIGTERM)
        return {"ok": True, "pid": pid, "name": name}
    except OSError as e:
        return {"ok": False, "error": str(e)}
