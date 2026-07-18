"""Security: real ClamAV scanning + malware-persistence heuristics + OS status.

Honest scope:
  * ClamAV is a real, open-source AV engine with an updatable signature DB. We
    shell out to it; we do NOT invent our own signatures.
  * The persistence heuristics list what auto-starts on your Mac and flag the
    unsigned / non-Apple / non-Developer-ID items — the spots Mac malware hides.
    A flag is a "look at this", not a verdict.
  * We also surface Gatekeeper / SIP / XProtect status, which are Apple's own
    real-time defences and do the heavy lifting for zero-days.
"""
from __future__ import annotations

import os
import plistlib
import shutil

from .util import HOME, expand, human, run


BREW_BIN = "/opt/homebrew/bin"
CLAMAV_ETC = "/opt/homebrew/etc/clamav"
CLAMAV_DB = "/opt/homebrew/var/lib/clamav"


def _bin(name):
    """Locate a clamav binary whether or not brew is on PATH."""
    p = shutil.which(name)
    if p:
        return p
    cand = os.path.join(BREW_BIN, name)
    return cand if os.path.exists(cand) else None


# ---------- ClamAV ----------

def clamav_status():
    clamscan = _bin("clamscan")
    freshclam = _bin("freshclam")
    installed = bool(clamscan)
    db_present = False
    db_age_days = None
    if os.path.isdir(CLAMAV_DB):
        for f in ("daily.cvd", "daily.cld", "main.cvd", "main.cld"):
            path = os.path.join(CLAMAV_DB, f)
            if os.path.exists(path):
                db_present = True
                import time

                db_age_days = int((time.time() - os.path.getmtime(path)) / 86400)
                break
    return {
        "installed": installed,
        "clamscan": clamscan,
        "freshclam": freshclam,
        "db_present": db_present,
        "db_age_days": db_age_days,
        "config_present": os.path.exists(os.path.join(CLAMAV_ETC, "freshclam.conf")),
    }


def ensure_freshclam_conf():
    """Create a minimal freshclam.conf from the sample if it's missing."""
    conf = os.path.join(CLAMAV_ETC, "freshclam.conf")
    if os.path.exists(conf):
        return True, conf
    sample = conf + ".sample"
    try:
        if os.path.exists(sample):
            with open(sample) as fh:
                text = fh.read()
            # The sample ships with an "Example" line that disables it.
            text = "\n".join(
                l for l in text.splitlines() if l.strip() != "Example"
            )
        else:
            text = "DatabaseMirror database.clamav.net\n"
        os.makedirs(CLAMAV_ETC, exist_ok=True)
        with open(conf, "w") as fh:
            fh.write(text)
        return True, conf
    except OSError as e:
        return False, str(e)


def update_db(progress=None):
    freshclam = _bin("freshclam")
    if not freshclam:
        return {"ok": False, "error": "freshclam not installed"}
    ok, info = ensure_freshclam_conf()
    if not ok:
        return {"ok": False, "error": "config: %s" % info}
    if progress:
        progress(0.2, "Downloading latest virus signatures...")
    code, out, err = run([freshclam, "--stdout"], timeout=600)
    return {"ok": code in (0,), "output": (out or "")[-3000:], "error": (err or "")[-1500:]}


def clamscan(path, progress=None):
    clam = _bin("clamscan")
    if not clam:
        return {"ok": False, "error": "clamscan not installed"}
    target = str(expand(path))
    if progress:
        progress(0.1, "Scanning %s ..." % target)
    code, out, err = run(
        [clam, "-r", "-i", "--stdout", "--no-summary=no", target], timeout=1800
    )
    infected = []
    for line in (out or "").splitlines():
        if line.rstrip().endswith("FOUND"):
            fpath, _, sig = line.rpartition(":")
            infected.append({"path": fpath.strip(), "signature": sig.replace("FOUND", "").strip()})
    summary = {}
    for line in (out or "").splitlines():
        if ":" in line and any(
            line.startswith(k) for k in ("Infected files", "Scanned files", "Data scanned", "Time")
        ):
            k, _, v = line.partition(":")
            summary[k.strip()] = v.strip()
    # clamscan exit codes: 0 clean, 1 virus found, 2 error
    return {
        "ok": code in (0, 1),
        "clean": code == 0,
        "infected": infected,
        "summary": summary,
        "error": (err or "")[-1000:] if code == 2 else "",
    }


# ---------- Persistence heuristics ----------

PERSIST_DIRS = [
    ("user", HOME / "Library/LaunchAgents"),
    ("global", expand("/Library/LaunchAgents")),
    ("global", expand("/Library/LaunchDaemons")),
]


def _codesign_info(binpath):
    """Return (signed, authority) for a binary path."""
    if not binpath or not os.path.exists(binpath):
        return False, "missing/unknown path"
    code, _out, err = run(["codesign", "-dv", "--verbose=2", binpath], timeout=15)
    text = err or ""
    if "not signed" in text or code != 0 and "Authority" not in text:
        if "Authority" not in text:
            return False, "unsigned"
    for line in text.splitlines():
        if line.startswith("Authority="):
            return True, line.split("=", 1)[1]
    return False, "unsigned"


def persistence_scan():
    """List every launch agent/daemon and flag the suspicious ones."""
    items = []
    for scope, d in PERSIST_DIRS:
        d = expand(d)
        if not d.exists():
            continue
        try:
            files = os.listdir(d)
        except OSError:
            continue
        for name in files:
            if not name.endswith(".plist"):
                continue
            full = d / name
            program = None
            try:
                with open(full, "rb") as fh:
                    data = plistlib.load(fh)
                program = data.get("Program")
                if not program:
                    args = data.get("ProgramArguments") or []
                    if args:
                        program = args[0]
            except Exception:  # noqa: BLE001
                data = {}
            signed, authority = _codesign_info(program)
            # Apple signs first-party binaries with an "Apple"/"Software Signing"
            # authority; third-party legit apps use a "Developer ID" cert.
            apple = ("Apple" in authority) or ("Software Signing" in authority)
            devid = "Developer ID" in authority
            suspicious = not (apple or devid)
            items.append(
                {
                    "label": name,
                    "path": str(full),
                    "scope": scope,
                    "program": program or "(none)",
                    "run_at_load": bool(data.get("RunAtLoad")) if isinstance(data, dict) else False,
                    "signed": signed,
                    "authority": authority,
                    "suspicious": suspicious,
                }
            )
    items.sort(key=lambda i: (not i["suspicious"], i["label"].lower()))
    return items


# ---------- OS protection status ----------

def protection_status():
    code, out, _ = run(["spctl", "--status"], timeout=8)
    gatekeeper = "enabled" if (code == 0 and "enabled" in out) else "disabled"

    code, out, _ = run(["csrutil", "status"], timeout=8)
    sip = "enabled" if (code == 0 and "enabled" in out.lower()) else "disabled/unknown"

    xprotect = _xprotect_version()
    return {"gatekeeper": gatekeeper, "sip": sip, "xprotect_version": xprotect}


def _xprotect_version():
    for plist in (
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
        "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
    ):
        try:
            with open(plist, "rb") as fh:
                data = plistlib.load(fh)
            return data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
        except Exception:  # noqa: BLE001
            continue
    return "unknown"


def overview():
    return {
        "clamav": clamav_status(),
        "protection": protection_status(),
    }
