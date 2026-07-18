"""Shared helpers: shell execution, size math, and path-safety guards.

Everything destructive in Bloom funnels through the safety checks here. The
golden rule: never delete anything unless its real (symlink-resolved) path sits
inside an explicitly allowed root.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path


HOME = Path(os.path.expanduser("~"))


def run(cmd, timeout=60, admin=False):
    """Run a command and return (returncode, stdout, stderr).

    If admin=True the command is run through osascript so macOS shows a native
    authentication dialog instead of us ever handling a password.
    """
    if admin:
        # Join into a single shell string for `do shell script`.
        joined = " ".join(_q(c) for c in cmd) if isinstance(cmd, (list, tuple)) else cmd
        script = 'do shell script "%s" with administrator privileges' % (
            joined.replace("\\", "\\\\").replace('"', '\\"')
        )
        cmd = ["osascript", "-e", script]
    try:
        p = subprocess.run(
            cmd,
            timeout=timeout,
            capture_output=True,
            text=True,
            shell=isinstance(cmd, str),
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after %ss" % timeout
    except FileNotFoundError as e:
        return 127, "", str(e)
    except Exception as e:  # noqa: BLE001 - surface anything unexpected to caller
        return 1, "", str(e)


def _q(s):
    """Quote a single shell argument."""
    s = str(s)
    if not s or any(c in s for c in " \t\"'\\$`"):
        return "'" + s.replace("'", "'\\''") + "'"
    return s


def human(nbytes):
    """1536 -> '1.5 KB'. Accepts int/float bytes."""
    n = float(nbytes or 0)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1024.0:
            if unit == "B":
                return "%d B" % int(n)
            return "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f EB" % n


def expand(path):
    return Path(os.path.expanduser(os.path.expandvars(str(path))))


def path_size(path, max_seconds=8):
    """Total bytes under path. Uses `du` for speed; falls back to os.walk.

    Bounded so a pathological tree can't hang the UI.
    """
    p = expand(path)
    if not p.exists():
        return 0
    if p.is_file():
        try:
            return p.stat().st_size
        except OSError:
            return 0
    code, out, _ = run(["du", "-sk", str(p)], timeout=max_seconds)
    if code == 0 and out:
        try:
            return int(out.split()[0]) * 1024
        except (ValueError, IndexError):
            pass
    # Fallback walk.
    total = 0
    for root, _dirs, files in os.walk(p, onerror=lambda e: None):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                continue
    return total


def resolve(path):
    """Real absolute path with symlinks resolved (does not require existence)."""
    try:
        return Path(os.path.realpath(os.path.expanduser(str(path))))
    except OSError:
        return expand(path)


def is_within(path, allowed_roots):
    """True only if the resolved path lives inside one of allowed_roots.

    This is the last line of defence before any deletion. `..` traversal and
    symlink escapes are neutralised because both sides are realpath-resolved.
    """
    target = resolve(path)
    for root in allowed_roots:
        r = resolve(root)
        try:
            target.relative_to(r)
            return True
        except ValueError:
            continue
    return False


def mounted_volumes():
    """Genuine, separate, WRITABLE mounted volumes — external drives et al.

    The boot volume (e.g. /Volumes/Macintosh HD) is excluded because it is a
    firmlink back to "/": treating it as a normal volume would whitelist the
    entire system. Hidden and read-only (backup) volumes are excluded too.
    """
    out = []
    try:
        names = sorted(os.listdir("/Volumes"))
    except OSError:
        return out
    for v in names:
        full = "/Volumes/" + v
        try:
            real = os.path.realpath(full)
        except OSError:
            continue
        if not real.startswith("/Volumes/"):   # boot volume resolves to "/"
            continue
        if v.startswith("."):
            continue
        if not os.path.isdir(full) or not os.access(full, os.W_OK):
            continue
        out.append((v, full))
    return out


def newest_mtime(path):
    try:
        return os.lstat(str(expand(path))).st_mtime
    except OSError:
        return 0
