"""System health snapshot: CPU, memory, disk, battery, uptime.

Uses only native macOS tools (sysctl, vm_stat, pmset) so there are no third
party dependencies to install just to read a few numbers.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import time

from .util import run, human


def _mem():
    code, out, _ = run(["sysctl", "-n", "hw.memsize"])
    total = int(out.strip()) if code == 0 and out.strip().isdigit() else 0

    code, out, _ = run(["vm_stat"])
    page = 4096
    stats = {}
    if code == 0:
        m = re.search(r"page size of (\d+) bytes", out)
        if m:
            page = int(m.group(1))
        for line in out.splitlines():
            m = re.match(r"\"?([\w ]+?)\"?:\s+([\d.]+)\.", line)
            if m:
                stats[m.group(1).strip()] = int(float(m.group(2)))
    # "used" ~= active + wired + compressed (a reasonable pressure proxy).
    used_pages = (
        stats.get("Pages active", 0)
        + stats.get("Pages wired down", 0)
        + stats.get("Pages occupied by compressor", 0)
    )
    used = used_pages * page
    return {
        "total": total,
        "used": used,
        "free": max(total - used, 0),
        "percent": round(used / total * 100, 1) if total else 0,
        "total_h": human(total),
        "used_h": human(used),
    }


def _disk():
    du = shutil.disk_usage("/")
    return {
        "total": du.total,
        "used": du.used,
        "free": du.free,
        "percent": round(du.used / du.total * 100, 1) if du.total else 0,
        "total_h": human(du.total),
        "used_h": human(du.used),
        "free_h": human(du.free),
    }


def _cpu():
    try:
        load1, load5, load15 = os.getloadavg()
    except OSError:
        load1 = load5 = load15 = 0.0
    ncpu = os.cpu_count() or 1
    return {
        "cores": ncpu,
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load15": round(load15, 2),
        # Load normalised to core count, capped for display sanity.
        "percent": min(round(load1 / ncpu * 100, 1), 100.0),
    }


def _battery():
    code, out, _ = run(["pmset", "-g", "batt"], timeout=8)
    if code != 0 or not out:
        return {"present": False}
    m = re.search(r"(\d+)%", out)
    pct = int(m.group(1)) if m else None
    state = "charging" if "AC Power" in out else "battery"
    charging = "charging" in out.lower() and "discharging" not in out.lower()
    result = {"present": pct is not None, "percent": pct, "power": state, "charging": charging}

    # Cycle count + condition are slower (system_profiler); best-effort.
    code, out, _ = run(["system_profiler", "SPPowerDataType"], timeout=12)
    if code == 0 and out:
        c = re.search(r"Cycle Count:\s*(\d+)", out)
        h = re.search(r"(Condition|Maximum Capacity):\s*(.+)", out)
        if c:
            result["cycles"] = int(c.group(1))
        m = re.search(r"Condition:\s*(.+)", out)
        if m:
            result["condition"] = m.group(1).strip()
        mc = re.search(r"Maximum Capacity:\s*(\d+)%", out)
        if mc:
            result["max_capacity"] = int(mc.group(1))
    return result


def _uptime():
    code, out, _ = run(["sysctl", "-n", "kern.boottime"])
    boot = None
    if code == 0:
        m = re.search(r"sec = (\d+)", out)
        if m:
            boot = int(m.group(1))
    if not boot:
        return {"seconds": 0, "text": "unknown"}
    secs = int(time.time()) - boot
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    parts = []
    if days:
        parts.append("%dd" % days)
    if hours:
        parts.append("%dh" % hours)
    parts.append("%dm" % mins)
    return {"seconds": secs, "text": " ".join(parts)}


def snapshot():
    """Full health dictionary for the dashboard header."""
    return {
        "hostname": platform.node(),
        "macos": platform.mac_ver()[0],
        "model": _model(),
        "cpu": _cpu(),
        "memory": _mem(),
        "disk": _disk(),
        "battery": _battery(),
        "uptime": _uptime(),
    }


def _model():
    code, out, _ = run(["sysctl", "-n", "hw.model"])
    return out.strip() if code == 0 else platform.machine()
