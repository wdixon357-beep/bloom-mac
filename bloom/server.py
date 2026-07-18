"""Local HTTP API + static host for the Bloom dashboard.

Design notes:
  * Binds to 127.0.0.1 only.
  * A random session token is minted at startup and embedded into index.html.
    Every /api call must echo it back (header or query). This blocks other local
    processes and malicious web pages (CSRF / DNS-rebinding) from driving Bloom.
  * The Host header is pinned to localhost for the same reason.
  * Long tasks (junk scan, clamscan, freshclam, maintenance) run as background
    jobs; the UI polls /api/job/<id>.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from . import APP_NAME, __version__
from .core import (
    background,
    cleaner,
    diskmap,
    diskspace,
    duplicates,
    healthscore,
    history,
    junk,
    maintenance,
    memory,
    perms,
    privacy,
    screenshots,
    security,
    settings,
    sysinfo,
    trash,
    uninstall,
)

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
TOKEN = secrets.token_urlsafe(24)

# Set by a second launch (via /api/show) to ask the running instance to bring
# its native window to the front. The menu-bar app polls this on the main thread.
SHOW_EVENT = threading.Event()

# ---------- remote access (phone/tablet over the LAN) ----------
# The dashboard normally binds to 127.0.0.1 only. When the user opts in, we start
# a SECOND listener on 0.0.0.0 so devices on the same Wi-Fi can reach it. It stays
# token-guarded, and only the machine's own LAN IP is accepted as a Host.
REMOTE_PORT = 8788
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
_remote = {"server": None, "ip": None, "port": REMOTE_PORT}


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # no packets sent; just picks the route's IP
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def _remote_url():
    if not _remote["ip"]:
        return None
    return "http://%s:%d/?token=%s" % (_remote["ip"], _remote["port"], TOKEN)


def remote_status():
    return {
        "enabled": bool(_remote["server"]),
        "url": _remote_url(),
        "ip": _remote["ip"],
        "port": _remote["port"],
    }


def enable_remote():
    if _remote["server"]:
        return remote_status()
    ip = lan_ip()
    try:
        httpd = ThreadingHTTPServer(("0.0.0.0", REMOTE_PORT), Handler)
    except OSError as e:
        return {"enabled": False, "error": "port %d busy: %s" % (REMOTE_PORT, e)}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    _remote.update(server=httpd, ip=ip)
    if ip:
        ALLOWED_HOSTS.add(ip)
    return remote_status()


def disable_remote():
    if _remote["server"]:
        try:
            _remote["server"].shutdown()
        except Exception:  # noqa: BLE001
            pass
        ALLOWED_HOSTS.discard(_remote["ip"] or "")
        _remote.update(server=None)
    return remote_status()

# ---------- background jobs ----------

_jobs = {}
_jobs_lock = threading.Lock()


def _new_job(kind):
    jid = uuid.uuid4().hex[:12]
    with _jobs_lock:
        _jobs[jid] = {
            "id": jid,
            "kind": kind,
            "status": "running",
            "progress": 0.0,
            "message": "Starting...",
            "result": None,
            "started": time.time(),
        }
    return jid


def _progress(jid):
    def cb(fraction, message):
        with _jobs_lock:
            if jid in _jobs:
                _jobs[jid]["progress"] = round(float(fraction), 3)
                _jobs[jid]["message"] = message

    return cb


def _run_job(jid, fn):
    try:
        result = fn(_progress(jid))
        with _jobs_lock:
            _jobs[jid].update(status="done", progress=1.0, result=result, message="Complete")
    except Exception as e:  # noqa: BLE001
        with _jobs_lock:
            _jobs[jid].update(status="error", result={"error": str(e)}, message=str(e))


def _spawn(kind, fn):
    jid = _new_job(kind)
    threading.Thread(target=_run_job, args=(jid, fn), daemon=True).start()
    return jid


# ---------- request handler ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "Bloom/%s" % __version__

    def log_message(self, *args):  # silence default logging
        pass

    # -- helpers --
    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        # Pin Host to known hosts (localhost, and the LAN IP when remote is on)
        # to defeat DNS rebinding. The token is still the real gate.
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ALLOWED_HOSTS:
            return False
        tok = self.headers.get("X-Bloom-Token")
        if not tok:
            tok = parse_qs(urlparse(self.path).query).get("token", [None])[0]
        return tok == TOKEN

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            return {}

    # -- routing --
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            # The page embeds the token, so over the LAN (remote mode) require the
            # token to hand it out. On localhost, local processes are trusted.
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):
                tok = parse_qs(parsed.query).get("token", [None])[0]
                if tok != TOKEN:
                    return self._send(403, "Add ?token=… to the URL", "text/plain")
            return self._serve_index()
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        if path.startswith("/api/"):
            if not self._authed():
                return self._send(403, {"error": "forbidden"})
            return self._api_get(path, parse_qs(parsed.query))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        if not self._authed():
            return self._send(403, {"error": "forbidden"})
        return self._api_post(path, self._body())

    # -- static --
    def _serve_index(self):
        try:
            with open(os.path.join(WEB_DIR, "index.html")) as fh:
                html = fh.read()
        except OSError:
            return self._send(500, "index missing", "text/plain")
        html = html.replace("__BLOOM_TOKEN__", TOKEN).replace("__BLOOM_VERSION__", __version__)
        return self._send(200, html, "text/html; charset=utf-8")

    def _serve_static(self, rel):
        rel = rel.lstrip("/")
        full = os.path.normpath(os.path.join(WEB_DIR, rel))
        if not full.startswith(WEB_DIR) or not os.path.isfile(full):
            return self._send(404, "not found", "text/plain")
        ctype = "text/plain"
        if full.endswith(".css"):
            ctype = "text/css"
        elif full.endswith(".js"):
            ctype = "application/javascript"
        elif full.endswith(".svg"):
            ctype = "image/svg+xml"
        with open(full, "rb") as fh:
            return self._send(200, fh.read(), ctype)

    # -- guarded image preview (screenshots / duplicate photos) --
    def _serve_user_image(self, raw):
        import os as _os

        home = _os.path.expanduser("~")
        real = _os.path.realpath(_os.path.expanduser(raw or ""))
        ext = _os.path.splitext(real)[1].lower()
        allowed = {".png", ".jpg", ".jpeg", ".gif", ".heic", ".heif", ".webp", ".tiff", ".bmp"}
        # Must be an image under home or a mounted volume, exist, and be a sane
        # size to inline. (Token-guarded; only our own dashboard can call this.)
        under_ok = real.startswith(home + _os.sep) or real.startswith("/Volumes/")
        if not under_ok or ext not in allowed or not _os.path.isfile(real):
            return self._send(404, "not found", "text/plain")
        try:
            if _os.path.getsize(real) > 30 * 1024 * 1024:
                return self._send(204, b"")
            with open(real, "rb") as fh:
                data = fh.read()
        except OSError:
            return self._send(404, "not found", "text/plain")
        ctype = {
            ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
            ".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp",
            ".tiff": "image/tiff", ".heic": "image/heic", ".heif": "image/heif",
        }.get(ext, "application/octet-stream")
        return self._send(200, data, ctype)

    # -- GET api --
    def _api_get(self, path, q):
        if path == "/api/health":
            return self._send(200, sysinfo.snapshot())
        if path == "/api/junk":
            return self._send(200, {"categories": junk.scan()})
        if path == "/api/diskmap":
            p = q.get("path", [None])[0]
            return self._send(200, diskmap.children(p))
        if path == "/api/large-old":
            mb = int(q.get("min_mb", ["200"])[0])
            days = int(q.get("days", ["90"])[0])
            return self._send(200, {"files": diskmap.large_old(mb, days)})
        if path == "/api/apps":
            return self._send(200, {"apps": uninstall.list_apps()})
        if path == "/api/leftovers":
            p = q.get("path", [""])[0]
            bid = q.get("bundle_id", [None])[0]
            return self._send(200, {"leftovers": uninstall.find_leftovers(p, bid)})
        if path == "/api/maintenance/tasks":
            return self._send(200, {"tasks": maintenance.list_tasks()})
        if path == "/api/security":
            return self._send(200, security.overview())
        if path == "/api/security/persistence":
            return self._send(200, {"items": security.persistence_scan()})
        if path == "/api/memory":
            return self._send(
                200, {"stats": memory.stats(), "top": memory.top_processes()}
            )
        if path == "/api/privacy":
            return self._send(200, privacy.overview())
        if path == "/api/healthscore":
            return self._send(200, healthscore.compute())
        if path == "/api/history":
            return self._send(200, {"entries": history.entries(), "summary": history.summary()})
        if path == "/api/settings":
            return self._send(200, {"settings": settings.load()})
        if path == "/api/remote":
            return self._send(200, remote_status())
        if path == "/api/background/disabled":
            return self._send(200, {"items": background.list_disabled()})
        if path == "/api/perms":
            return self._send(200, perms.status())
        if path == "/api/roots":
            return self._send(200, {"presets": duplicates.suggested_roots()})
        if path == "/api/file":
            return self._serve_user_image(q.get("path", [""])[0])
        if path.startswith("/api/job/"):
            jid = path.rsplit("/", 1)[-1]
            with _jobs_lock:
                job = _jobs.get(jid)
            return self._send(200, job or {"error": "no such job"})
        return self._send(404, {"error": "unknown endpoint"})

    # -- POST api --
    def _api_post(self, path, body):
        if path == "/api/clean":
            keys = body.get("categories") or []
            jid = _spawn("clean", lambda cb: cleaner.clean(keys, progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/uninstall":
            app = body.get("path", "")
            bid = body.get("bundle_id")
            return self._send(200, uninstall.uninstall(app, bid))
        if path == "/api/maintenance/run":
            return self._send(200, maintenance.run_task(body.get("task", "")))
        if path == "/api/security/update":
            jid = _spawn("clamav-update", lambda cb: security.update_db(progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/security/scan":
            target = body.get("path") or os.path.expanduser("~")
            jid = _spawn("clamscan", lambda cb: security.clamscan(target, progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/show":
            # A second launch is asking us to surface the native window.
            SHOW_EVENT.set()
            return self._send(200, {"ok": True})
        if path == "/api/open-fda":
            return self._send(200, perms.open_settings())
        if path == "/api/duplicates/scan":
            kind = body.get("kind", "files")
            roots = body.get("roots")
            jid = _spawn("duplicates", lambda cb: duplicates.scan(kind, roots, progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/screenshots/scan":
            jid = _spawn("screenshots", lambda cb: screenshots.find(progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/trash":
            paths = body.get("paths") or []
            jid = _spawn("trash", lambda cb: trash.trash(paths, progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/memory/quit":
            return self._send(200, memory.quit_process(body.get("pid")))
        if path == "/api/privacy/clear":
            b = body.get("browser", "")
            items = body.get("items") or []
            jid = _spawn("privacy", lambda cb: privacy.clear(b, items, progress=cb))
            return self._send(200, {"job": jid})
        if path == "/api/privacy/quit-browser":
            return self._send(200, privacy.quit_browser(body.get("browser", "")))
        if path == "/api/privacy/clear-recents":
            return self._send(200, privacy.clear_recents())
        if path == "/api/background/disable":
            return self._send(200, background.disable(body.get("name", "")))
        if path == "/api/background/enable":
            return self._send(200, background.enable(body.get("name", "")))
        if path == "/api/settings":
            return self._send(200, settings.save(body.get("settings") or body))
        if path == "/api/remote":
            want = bool(body.get("enabled"))
            settings.save({"remote_access": want})
            status = enable_remote() if want else disable_remote()
            return self._send(200, status)
        if path == "/api/diskspace":
            jid = _spawn("diskspace", lambda cb: diskspace.overview())
            return self._send(200, {"job": jid})
        if path == "/api/diskspace/free":
            keys = body.get("categories") or []
            empty = bool(body.get("empty_trash"))
            jid = _spawn(
                "diskspace-free",
                lambda cb: diskspace.free(keys, empty_trash=empty, progress=cb),
            )
            return self._send(200, {"job": jid})
        return self._send(404, {"error": "unknown endpoint"})


def make_server(port=0):
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return httpd


def url_for(httpd):
    port = httpd.server_address[1]
    return "http://127.0.0.1:%d/?token=%s" % (port, TOKEN)


if __name__ == "__main__":
    import webbrowser

    port = int(os.environ.get("BLOOM_PORT", "0"))
    srv = make_server(port)
    link = url_for(srv)
    print("%s %s serving at %s" % (APP_NAME, __version__, link))
    if os.environ.get("BLOOM_OPEN", "1") == "1":
        webbrowser.open(link)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
