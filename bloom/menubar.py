"""Bloom menu-bar app.

Lives in the macOS menu bar, runs the local dashboard server in a background
thread, shows at-a-glance disk/memory, and opens the full dashboard on click.

Run with:  python3 -m bloom.menubar
"""
from __future__ import annotations

import threading
import webbrowser

try:
    import rumps
except ImportError:  # pragma: no cover - friendly message if dep missing
    raise SystemExit(
        "rumps is not installed. Run ./install.sh, or: pip3 install rumps"
    )

import fcntl
import os
import sys
import urllib.request
from urllib.parse import urlparse, parse_qs

from . import __version__
from . import server as _server
from .core import sysinfo
from .server import make_server, url_for

# Native window (WKWebView). If the WebKit bindings are somehow missing, we fall
# back to the browser so the app still works.
try:
    from .webview import DashboardWindow

    _NATIVE_WINDOW = True
except Exception:  # noqa: BLE001
    DashboardWindow = None
    _NATIVE_WINDOW = False

_ICON = os.path.join(os.path.dirname(__file__), "web", "menubar_icon.png")
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # ~/Bloom

# Safe one-click clean: every junk category EXCEPT the Trash (caches/logs/temp
# that apps rebuild automatically). Never touches documents, photos, or Trash.
_QUICK_KEYS = [
    "user_cache", "user_logs", "crash_reports", "browser_cache",
    "xcode", "dev_cache", "app_updates", "ios_updates", "mail_downloads",
]
_LOCK_FILE = os.path.join(_ROOT, ".bloom.lock")
_URL_FILE = os.path.join(_ROOT, ".bloom_url")


class BloomApp(rumps.App):
    def __init__(self):
        icon = _ICON if os.path.exists(_ICON) else None
        super().__init__(
            "Bloom",
            title=None if icon else "◈",
            icon=icon,
            template=True,  # let macOS tint the emblem for light/dark menu bars
            quit_button=None,
        )
        self._httpd = make_server(0)
        self._url = url_for(self._httpd)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        # Publish our dashboard URL so a second launch can reach us.
        try:
            with open(_URL_FILE, "w") as fh:
                fh.write(self._url)
        except OSError:
            pass

        # The native dashboard window (created lazily on first show).
        self._win = DashboardWindow(self._url, title="Bloom") if _NATIVE_WINDOW else None

        # If the user left remote access on, bring it up on launch.
        try:
            from .core import settings as _settings

            if _settings.get("remote_access"):
                _server.enable_remote()
        except Exception:  # noqa: BLE001
            pass

        self.quick_item = rumps.MenuItem("⚡  Clear Space Quickly", callback=self.quick_clean)
        self.freemem_item = rumps.MenuItem("Free Memory", callback=self.free_memory)
        self.disk_item = rumps.MenuItem("Disk: …")
        self.mem_item = rumps.MenuItem("Memory: …")
        self.up_item = rumps.MenuItem("Uptime: …")
        self.menu = [
            self.quick_item,
            rumps.MenuItem("Open Dashboard…", callback=self.open_dashboard),
            None,
            self.disk_item,
            self.mem_item,
            self.up_item,
            None,
            self.freemem_item,
            rumps.MenuItem("Quit Bloom", callback=self.quit),
        ]
        self.refresh()
        # Show reclaimable space right in the menu; refresh in the background so
        # the click stays instant.
        threading.Thread(target=self._update_reclaimable, daemon=True).start()

        # When launched by double-clicking Bloom.app, open the dashboard window.
        # (Silent login-agent starts skip this and just sit in the menu bar.)
        if os.environ.get("BLOOM_OPEN_DASHBOARD") == "1":
            self.open_dashboard(None)

    @rumps.timer(30)
    def _tick(self, _):
        self.refresh()

    @rumps.timer(180)
    def _tick_reclaimable(self, _):
        threading.Thread(target=self._update_reclaimable, daemon=True).start()

    @rumps.timer(1)
    def _poll_show(self, _):
        # A second launch asked us (via /api/show) to surface the window.
        if _server.SHOW_EVENT.is_set():
            _server.SHOW_EVENT.clear()
            self.open_dashboard(None)

    @rumps.timer(300)
    def _proactive_alerts(self, _):
        """Warn the user (once per condition) when something needs attention —
        like CleanMyMac's menu app. Never nags: re-alerts only after a condition
        clears and recurs."""
        def work():
            try:
                from .core import settings, sysinfo, memory

                if not settings.get("alerts_enabled"):
                    return
                fired = getattr(self, "_alerted", set())
                h = sysinfo.snapshot()

                dp = h["disk"]["percent"]
                thresh = settings.get("disk_alert_percent") or 90
                if dp >= thresh and "disk" not in fired:
                    fired.add("disk")
                    self._notify("Disk almost full",
                                 "%.0f%% used — %s free" % (dp, h["disk"]["free_h"]),
                                 "Open Bloom → Free Space to reclaim room.")
                elif dp < thresh - 3:
                    fired.discard("disk")

                if settings.get("memory_alert_pressure"):
                    pressure = memory.stats()["pressure"]
                    if pressure == "critical" and "mem" not in fired:
                        fired.add("mem")
                        self._notify("Memory pressure critical",
                                     "Your Mac is low on memory",
                                     "Open Bloom → Memory to free some up.")
                    elif pressure == "normal":
                        fired.discard("mem")

                self._alerted = fired
            except Exception:  # noqa: BLE001
                pass

        threading.Thread(target=work, daemon=True).start()

    def _notify(self, title, subtitle, message):
        try:
            rumps.notification(title, subtitle, message)
        except Exception:  # noqa: BLE001
            pass

    @rumps.timer(6 * 3600)
    def _autoupdate_signatures(self, _):
        """Keep ClamAV virus signatures fresh: if the database is more than two
        days old, refresh it quietly in the background."""
        def work():
            try:
                from .core import security

                st = security.clamav_status()
                if st["installed"] and (
                    not st["db_present"] or (st["db_age_days"] or 0) >= 2
                ):
                    security.update_db()
            except Exception:  # noqa: BLE001
                pass

        threading.Thread(target=work, daemon=True).start()

    def refresh(self):
        try:
            h = sysinfo.snapshot()
            self.disk_item.title = "Disk: %s free (%s%% used)" % (
                h["disk"]["free_h"], h["disk"]["percent"]
            )
            self.mem_item.title = "Memory: %s used (%s%%)" % (
                h["memory"]["used_h"], h["memory"]["percent"]
            )
            self.up_item.title = "Uptime: %s" % h["uptime"]["text"]
            # If we're showing the emblem icon, add a "!" next to it only when the
            # disk is nearly full; otherwise keep the plain emblem/glyph.
            full = h["disk"]["percent"] >= 90
            if os.path.exists(_ICON):
                self.title = " !" if full else None
            else:
                self.title = "◈!" if full else "◈"
        except Exception:  # noqa: BLE001
            pass

    def open_dashboard(self, _):
        if self._win is not None:
            self._win.show()
        else:  # fallback if native window is unavailable
            webbrowser.open(self._url)

    # -- quick actions straight from the menu bar --
    def quick_clean(self, _):
        resp = rumps.alert(
            title="Clear Space Quickly",
            message="Remove caches, logs, and temporary files that apps rebuild "
            "automatically?\n\nYour documents, photos, and Trash are left "
            "untouched. This is logged in Bloom's Activity.",
            ok="Clear Now",
            cancel="Cancel",
        )
        if resp != 1:
            return
        self.quick_item.title = "⚡  Clearing…"

        def work():
            try:
                from .core import cleaner

                res = cleaner.clean(_QUICK_KEYS)
                freed = res.get("freed_h", "0 B")
                self._notify("Space cleared", "Freed %s" % freed,
                             "Caches, logs and temp files tidied up.")
            except Exception:  # noqa: BLE001
                self._notify("Clear Space", "Couldn't finish", "Open Bloom to try Cleanup.")
            self.refresh()
            self._update_reclaimable()

        threading.Thread(target=work, daemon=True).start()

    def free_memory(self, _):
        resp = rumps.alert(
            title="Free Memory",
            message="Release inactive memory and cached files system-wide "
            "(runs macOS `purge`). macOS will ask for your admin password. "
            "Your apps stay open.",
            ok="Free Memory",
            cancel="Cancel",
        )
        if resp != 1:
            return

        def work():
            try:
                from .core import maintenance

                r = maintenance.run_task("free_ram")
                self._notify("Memory", "Done" if r.get("ok") else "Couldn't free memory",
                             "Inactive memory released." if r.get("ok") else "")
            except Exception:  # noqa: BLE001
                pass
            self.refresh()

        threading.Thread(target=work, daemon=True).start()

    def _update_reclaimable(self):
        """Update the quick-clean menu label with the reclaimable amount."""
        try:
            from .core import junk
            from .core.util import human

            total = junk.total_reclaimable(_QUICK_KEYS)
            label = "⚡  Clear Space Quickly"
            if total > 0:
                label += "  —  %s" % human(total)
            self.quick_item.title = label
        except Exception:  # noqa: BLE001
            pass

    def quit(self, _):
        try:
            self._httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass
        rumps.quit_application()


def _install_reopen_handler():
    """Handle macOS 'reopen' events (double-clicking Bloom.app or its Dock icon
    while it's already running). Without this, those clicks do nothing, because
    LaunchServices routes them to the running process as an AppleEvent instead
    of starting a new one."""
    try:
        import objc
        from rumps.rumps import NSApp as _RumpsDelegate

        def _reopen(self, sender, has_windows):
            _server.SHOW_EVENT.set()  # main-thread timer opens the window
            return True

        objc.classAddMethods(
            _RumpsDelegate,
            [
                objc.selector(
                    _reopen,
                    selector=b"applicationShouldHandleReopen:hasVisibleWindows:",
                    signature=b"Z@:@Z",
                )
            ],
        )
        return True
    except Exception:  # noqa: BLE001 - reopen is enhancement, not launch-critical
        return False


def _acquire_singleton():
    """Hold an exclusive lock so only one Bloom runs. Returns the open file
    handle (keep it alive) if we're the primary, else None."""
    fh = open(_LOCK_FILE, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


def _signal_running_instance():
    """Tell the already-running Bloom (via its saved URL + token) to show its
    window. Falls back to opening the browser if the call can't be made."""
    try:
        with open(_URL_FILE) as fh:
            url = fh.read().strip()
    except OSError:
        return
    if not url:
        return
    parsed = urlparse(url)
    token = parse_qs(parsed.query).get("token", [""])[0]
    show_url = "%s://%s/api/show" % (parsed.scheme, parsed.netloc)
    try:
        req = urllib.request.Request(show_url, data=b"{}", method="POST")
        req.add_header("X-Bloom-Token", token)
        req.add_header("Content-Type", "application/json")
        urllib.request.urlopen(req, timeout=4)
    except Exception:  # noqa: BLE001
        webbrowser.open(url)


def main():
    # Retry the singleton lock briefly: during an agent restart the old process
    # may still be shutting down when we start. Without this grace window a
    # restart could race, both instances bail, and NOTHING ends up running.
    lock = None
    import time as _time

    for _ in range(12):  # up to ~3 seconds
        lock = _acquire_singleton()
        if lock is not None:
            break
        _time.sleep(0.25)
    if lock is None:
        # A healthy instance really is running — ask it to bring its window
        # forward rather than adding a second menu-bar emblem.
        _signal_running_instance()
        print("Bloom is already running; asked it to show its window.")
        return

    print("Bloom %s starting in the menu bar…" % __version__, flush=True)
    _install_reopen_handler()
    app = BloomApp()
    app._lock = lock  # keep the lock handle alive for the process lifetime
    app.run()


def _run_with_crash_log():
    """Run main(); if anything escapes, write a full traceback to the log so a
    failure is never silent, then re-raise."""
    import faulthandler
    import traceback

    log_path = os.path.expanduser("~/Library/Logs/Bloom.log")
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        crash_fh = open(log_path, "a", buffering=1)
        faulthandler.enable(crash_fh)  # native crashes (segfaults) get traces too
    except OSError:
        crash_fh = None
    try:
        main()
    except Exception:
        if crash_fh:
            crash_fh.write("\n=== Bloom crashed ===\n")
            traceback.print_exc(file=crash_fh)
        raise


if __name__ == "__main__":
    _run_with_crash_log()
