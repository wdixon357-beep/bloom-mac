"""A single 0-100 health score + the specific issues behind it.

Combines disk, memory pressure, reclaimable junk, and security posture into one
number the dashboard can show at a glance — with a prioritized issue list that
deep-links to the section that fixes each one.
"""
from __future__ import annotations

from . import junk, memory, security, sysinfo


def compute():
    issues = []
    score = 100

    h = sysinfo.snapshot()

    # --- disk ---
    dp = h["disk"]["percent"]
    if dp >= 90:
        score -= 20
        issues.append({"sev": "high", "text": "Disk %.0f%% full (%s free)" % (dp, h["disk"]["free_h"]), "view": "freespace"})
    elif dp >= 80:
        score -= 10
        issues.append({"sev": "med", "text": "Disk getting full (%.0f%%)" % dp, "view": "freespace"})
    elif dp >= 70:
        score -= 5

    # --- memory pressure ---
    try:
        mem = memory.stats()
        if mem["pressure"] == "critical":
            score -= 15
            issues.append({"sev": "high", "text": "Memory pressure is critical", "view": "memory"})
        elif mem["pressure"] == "warning":
            score -= 8
            issues.append({"sev": "med", "text": "Memory pressure elevated", "view": "memory"})
    except Exception:  # noqa: BLE001
        pass

    # --- reclaimable junk ---
    try:
        reclaim = junk.total_reclaimable()
        gb = reclaim / (1024 ** 3)
        if gb >= 20:
            score -= 10
            issues.append({"sev": "med", "text": "%.0f GB of junk to clean" % gb, "view": "freespace"})
        elif gb >= 5:
            score -= 5
            issues.append({"sev": "low", "text": "%.1f GB of junk to clean" % gb, "view": "cleanup"})
        elif gb >= 1:
            score -= 2
    except Exception:  # noqa: BLE001
        pass

    # --- security ---
    try:
        sec = security.overview()
        p = sec["protection"]
        if p["gatekeeper"] != "enabled":
            score -= 20
            issues.append({"sev": "high", "text": "Gatekeeper is disabled", "view": "security"})
        if not p["sip"].startswith("enabled"):
            score -= 15
            issues.append({"sev": "high", "text": "System Integrity Protection is off", "view": "security"})
        if not sec["clamav"]["installed"]:
            score -= 5
            issues.append({"sev": "low", "text": "Virus scanner not installed", "view": "security"})
        elif not sec["clamav"]["db_present"]:
            score -= 4
            issues.append({"sev": "low", "text": "Virus signatures missing", "view": "security"})
        elif (sec["clamav"].get("db_age_days") or 0) >= 14:
            score -= 3
            issues.append({"sev": "low", "text": "Virus signatures are stale", "view": "security"})
    except Exception:  # noqa: BLE001
        pass

    score = max(0, min(100, score))
    if score >= 90:
        grade, tone = "Excellent", "good"
    elif score >= 75:
        grade, tone = "Good", "good"
    elif score >= 55:
        grade, tone = "Fair", "warn"
    else:
        grade, tone = "Needs attention", "bad"

    order = {"high": 0, "med": 1, "low": 2}
    issues.sort(key=lambda i: order.get(i["sev"], 3))
    return {"score": score, "grade": grade, "tone": tone, "issues": issues}
