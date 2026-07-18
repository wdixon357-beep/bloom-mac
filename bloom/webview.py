"""Native macOS dashboard window.

Renders the Bloom dashboard inside a real app window using WKWebView (the same
engine Safari uses) — so Bloom behaves like a standalone Mac application, not a
web page in a browser. No browser is ever launched.
"""
from __future__ import annotations

import objc
from AppKit import (
    NSApp,
    NSApplicationActivateIgnoringOtherApps,
    NSApplicationActivationPolicyRegular,
    NSBackingStoreBuffered,
    NSRunningApplication,
    NSWindow,
    NSWindowStyleMaskClosable,
    NSWindowStyleMaskMiniaturizable,
    NSWindowStyleMaskResizable,
    NSWindowStyleMaskTitled,
)
from Foundation import NSMakeRect, NSObject, NSURL, NSURLRequest
from WebKit import WKWebView, WKWebViewConfiguration


class _Activator(NSObject):
    """Re-asserts activation shortly after show(). macOS often ignores the
    first activation attempt made immediately after an app switches from
    accessory to regular, so we fire again once the run loop has settled."""

    def initWithWindow_(self, win):
        self = objc.super(_Activator, self).init()
        self._win = win
        return self

    def fire_(self, _arg):
        try:
            NSRunningApplication.currentApplication().activateWithOptions_(
                NSApplicationActivateIgnoringOtherApps
            )
            NSApp().activateIgnoringOtherApps_(True)
            if self._win is not None:
                self._win.makeKeyAndOrderFront_(None)
        except Exception:  # noqa: BLE001
            pass


class _NavDelegate(NSObject):
    """Reports page-load success/failure back to Python."""

    def initWithCallback_(self, cb):
        self = objc.super(_NavDelegate, self).init()
        self._cb = cb
        return self

    def webView_didFinishNavigation_(self, wv, nav):
        if self._cb:
            self._cb(True, None)

    def webView_didFailNavigation_withError_(self, wv, nav, err):
        if self._cb:
            self._cb(False, str(err))

    def webView_didFailProvisionalNavigation_withError_(self, wv, nav, err):
        if self._cb:
            self._cb(False, str(err))


class DashboardWindow:
    """A lazily-created, reusable native window that hosts the dashboard."""

    def __init__(self, url, title="Bloom", on_load=None):
        self.url = url
        self.title = title
        self._on_load = on_load
        self._window = None
        self._webview = None
        self._delegate = None

    def _build(self):
        rect = NSMakeRect(0, 0, 1200, 820)
        style = (
            NSWindowStyleMaskTitled
            | NSWindowStyleMaskClosable
            | NSWindowStyleMaskResizable
            | NSWindowStyleMaskMiniaturizable
        )
        win = NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            rect, style, NSBackingStoreBuffered, False
        )
        win.setTitle_(self.title)
        win.setReleasedWhenClosed_(False)
        win.setMinSize_((900, 600))

        config = WKWebViewConfiguration.alloc().init()
        wv = WKWebView.alloc().initWithFrame_configuration_(rect, config)
        self._delegate = _NavDelegate.alloc().initWithCallback_(self._on_load)
        wv.setNavigationDelegate_(self._delegate)
        win.setContentView_(wv)

        req = NSURLRequest.requestWithURL_(NSURL.URLWithString_(self.url))
        wv.loadRequest_(req)
        win.center()
        self._window = win
        self._webview = wv

    # Replays the welcome splash when the window is re-opened (the page stays
    # loaded between opens, so we restart the CSS animation by hand).
    _REPLAY_WELCOME = """
      (function () {
        var w = document.getElementById('welcome');
        if (!w) return;
        // Refresh the greeting + pick a new quote for this open.
        if (window.freshWelcome) { try { window.freshWelcome(); } catch (e) {} }
        var i = w.querySelector('.welcome-inner');
        w.classList.remove('done');
        w.style.animation = 'none';
        if (i) i.style.animation = 'none';
        void w.offsetWidth;
        w.style.animation = '';
        if (i) i.style.animation = '';
      })();
    """

    def show(self):
        """Create (if needed), reload if closed-empty, and bring to front."""
        first = self._window is None
        if first:
            self._build()
        elif self._webview is not None:
            try:
                self._webview.evaluateJavaScript_completionHandler_(
                    self._REPLAY_WELCOME, None
                )
            except Exception:  # noqa: BLE001
                pass
        # Become a regular foreground app so we get a Dock icon + focus.
        try:
            NSApp().setActivationPolicy_(NSApplicationActivationPolicyRegular)
        except Exception:  # noqa: BLE001
            pass
        # Modern macOS is strict about background apps stealing focus — use the
        # full arsenal so the window reliably lands in front of the user:
        try:
            NSRunningApplication.currentApplication().activateWithOptions_(
                NSApplicationActivateIgnoringOtherApps
            )
        except Exception:  # noqa: BLE001
            pass
        try:
            NSApp().activateIgnoringOtherApps_(True)
        except Exception:  # noqa: BLE001
            pass
        self._window.makeKeyAndOrderFront_(None)
        self._window.orderFrontRegardless()  # front even if activation is denied
        # Second pass after the run loop settles — the first attempt right after
        # a policy change is frequently ignored on modern macOS.
        try:
            if not hasattr(self, "_activator") or self._activator is None:
                self._activator = _Activator.alloc().initWithWindow_(self._window)
            self._activator.performSelector_withObject_afterDelay_(b"fire:", None, 0.4)
        except Exception:  # noqa: BLE001
            pass

    def reload(self):
        if self._webview is not None:
            self._webview.reload_(None)
