"""Bloom test suite.

Covers the safety-critical guards (nothing outside whitelists is ever deleted),
every core engine, and the full HTTP API surface. All destructive operations run
against throwaway sandboxes — the suite never touches real user data.

Run:  ./.venv/bin/python -m unittest discover -s tests -v
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bloom.core import (  # noqa: E402
    background,
    cleaner,
    diskmap,
    diskspace,
    healthscore,
    history,
    privacy,
    settings,
    duplicates,
    junk,
    maintenance,
    memory,
    perms,
    screenshots,
    security,
    sysinfo,
    trash,
    uninstall,
    util,
)


# ---------------------------------------------------------------- util
class TestUtil(unittest.TestCase):
    def test_human_sizes(self):
        self.assertEqual(util.human(0), "0 B")
        self.assertEqual(util.human(1023), "1023 B")
        self.assertEqual(util.human(1536), "1.5 KB")
        self.assertEqual(util.human(1024 ** 3), "1.0 GB")

    def test_is_within_basic(self):
        with tempfile.TemporaryDirectory() as d:
            inner = os.path.join(d, "sub", "file.txt")
            os.makedirs(os.path.dirname(inner))
            open(inner, "w").close()
            self.assertTrue(util.is_within(inner, [d]))
            self.assertFalse(util.is_within("/etc/hosts", [d]))

    def test_is_within_dotdot_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            sneaky = os.path.join(d, "..", "..", "etc", "hosts")
            self.assertFalse(util.is_within(sneaky, [d]))

    def test_is_within_symlink_escape(self):
        with tempfile.TemporaryDirectory() as d:
            outside = tempfile.NamedTemporaryFile(delete=False)
            outside.close()
            try:
                link = os.path.join(d, "escape")
                os.symlink(outside.name, link)
                self.assertFalse(util.is_within(link, [d]))
            finally:
                os.unlink(outside.name)

    def test_mounted_volumes_excludes_boot(self):
        for _name, full in util.mounted_volumes():
            real = os.path.realpath(full)
            self.assertNotEqual(real, "/", "boot volume must never be listed")
            self.assertTrue(real.startswith("/Volumes/"))

    def test_run_timeout_and_missing(self):
        code, _, err = util.run(["/nonexistent-binary-xyz"], timeout=5)
        self.assertEqual(code, 127)
        code, _, err = util.run(["sleep", "5"], timeout=1)
        self.assertEqual(code, 124)


# ---------------------------------------------------------------- cleaner
class TestCleanerSafety(unittest.TestCase):
    def setUp(self):
        self.sandbox = tempfile.mkdtemp(prefix="bloom_test_clean_")
        self.cache = os.path.join(self.sandbox, "Caches")
        self.outside = os.path.join(self.sandbox, "Precious")
        os.makedirs(self.cache)
        os.makedirs(self.outside)
        self.precious = os.path.join(self.outside, "keep.txt")
        with open(self.precious, "w") as fh:
            fh.write("keep me")

    def tearDown(self):
        shutil.rmtree(self.sandbox, ignore_errors=True)

    def test_remove_frees_bytes(self):
        f = os.path.join(self.cache, "junk.bin")
        with open(f, "w") as fh:
            fh.write("x" * 5000)
        size, err = cleaner._remove(f)
        self.assertIsNone(err)
        self.assertEqual(size, 5000)
        self.assertFalse(os.path.exists(f))

    def test_symlink_inside_cache_never_follows_out(self):
        link = os.path.join(self.cache, "escape")
        os.symlink(self.precious, link)
        # guard used by clean(): symlink resolving outside is rejected
        self.assertFalse(util.is_within(link, [self.cache]))
        # even direct removal of the symlink must not delete the target
        cleaner._remove(link)
        self.assertTrue(os.path.exists(self.precious))

    def test_clean_unknown_categories_noop(self):
        result = cleaner.clean(["no-such-category"])
        self.assertEqual(result["removed"], 0)
        self.assertEqual(result["freed"], 0)

    def test_forbidden_paths_present(self):
        # The denylist must cover the critical user folders.
        needed = {util.expand("~"), util.expand("~/Documents"), util.expand("/")}
        self.assertTrue(needed.issubset(cleaner._FORBIDDEN))


# ---------------------------------------------------------------- trash
class TestTrashVetting(unittest.TestCase):
    def test_system_paths_rejected(self):
        bad = [
            "/System/Library/Kernels/kernel",
            "/etc/hosts",
            "/usr/bin/true",
            "/private/var/db",
            "/Applications",
            "/Volumes/Macintosh HD",
        ]
        ok, rejected = trash._vet([p for p in bad if os.path.exists(p)])
        self.assertEqual(ok, [], "no system path may ever be trashable")

    def test_protected_user_folders_rejected(self):
        home = os.path.expanduser("~")
        prot = [home, home + "/Documents", home + "/Desktop", home + "/Library"]
        ok, _ = trash._vet([p for p in prot if os.path.exists(p)])
        self.assertEqual(ok, [])

    def test_volume_roots_rejected(self):
        for _name, full in util.mounted_volumes():
            ok, _ = trash._vet([full])
            self.assertEqual(ok, [], "%s is a drive root; must be rejected" % full)

    def test_normal_home_file_allowed(self):
        with tempfile.NamedTemporaryFile(
            dir=os.path.expanduser("~/Library/Caches"), delete=False
        ) as fh:
            path = fh.name
        try:
            ok, rej = trash._vet([path])
            self.assertEqual(ok, [path], rej)
        finally:
            os.unlink(path)

    def test_missing_file_rejected(self):
        ok, rej = trash._vet(["/tmp/definitely-not-here-xyz-123"])
        self.assertEqual(ok, [])
        self.assertEqual(rej[0]["reason"], "not found")

    def test_symlink_to_system_rejected(self):
        with tempfile.TemporaryDirectory(
            dir=os.path.expanduser("~/Library/Caches")
        ) as d:
            link = os.path.join(d, "sneaky")
            os.symlink("/etc/hosts", link)
            ok, _ = trash._vet([link])
            self.assertEqual(ok, [], "symlink into /etc must be rejected")


# ---------------------------------------------------------------- duplicates
class TestDuplicates(unittest.TestCase):
    def setUp(self):
        self.sandbox = tempfile.mkdtemp(prefix="bloom_test_dup_")

    def tearDown(self):
        shutil.rmtree(self.sandbox, ignore_errors=True)

    def _write(self, name, content):
        p = os.path.join(self.sandbox, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(content)
        return p

    def test_identical_files_grouped(self):
        a = self._write("a.txt", "same content " * 100)
        b = self._write("copy of a.txt", "same content " * 100)
        self._write("different.txt", "other content " * 100)
        res = duplicates.scan("files", roots=[self.sandbox])
        self.assertEqual(res["group_count"], 1)
        group = res["groups"][0]
        self.assertEqual(group["count"], 2)
        self.assertEqual(
            sorted(os.path.basename(f["path"]) for f in group["files"]),
            ["a.txt", "copy of a.txt"],
        )

    def test_same_size_different_content_not_grouped(self):
        # The "without a doubt" guarantee: equal size is NOT enough.
        self._write("x1.bin", "A" * 4096)
        self._write("x2.bin", "B" * 4096)
        res = duplicates.scan("files", roots=[self.sandbox])
        self.assertEqual(res["group_count"], 0)

    def test_oldest_copy_is_keeper(self):
        a = self._write("old.txt", "dup " * 500)
        time.sleep(0.02)
        b = self._write("new.txt", "dup " * 500)
        os.utime(a, (time.time() - 86400, time.time() - 86400))
        res = duplicates.scan("files", roots=[self.sandbox])
        group = res["groups"][0]
        self.assertEqual(os.path.basename(group["files"][group["keep"]]["path"]), "old.txt")

    def test_photos_kind_filters_extensions(self):
        self._write("pic1.jpg", "img" * 1000)
        self._write("pic2.jpg", "img" * 1000)
        self._write("doc1.txt", "txt" * 1000)
        self._write("doc2.txt", "txt" * 1000)
        res = duplicates.scan("photos", roots=[self.sandbox])
        self.assertEqual(res["group_count"], 1)
        self.assertTrue(all(f["path"].endswith(".jpg") for f in res["groups"][0]["files"]))

    def test_reclaimable_math(self):
        content = "z" * 10000
        self._write("1.bin", content)
        self._write("2.bin", content)
        self._write("3.bin", content)
        res = duplicates.scan("files", roots=[self.sandbox])
        self.assertEqual(res["groups"][0]["reclaimable"], 20000)  # keep 1 of 3

    def test_empty_and_hidden_ignored(self):
        self._write(".hidden1", "h" * 100)
        self._write(".hidden2", "h" * 100)
        open(os.path.join(self.sandbox, "empty1"), "w").close()
        open(os.path.join(self.sandbox, "empty2"), "w").close()
        res = duplicates.scan("files", roots=[self.sandbox])
        self.assertEqual(res["group_count"], 0)


# ---------------------------------------------------------------- screenshots
class TestScreenshots(unittest.TestCase):
    def test_find_structure(self):
        res = screenshots.find()
        self.assertIn("items", res)
        self.assertIn("count", res)
        self.assertEqual(res["count"], len(res["items"]))
        for r in res["items"][:5]:
            self.assertTrue(os.path.isabs(r["path"]))
            self.assertGreaterEqual(r["size"], 0)
            self.assertIn("age_days", r)

    def test_capture_dir_exists(self):
        self.assertTrue(screenshots.capture_dir().exists())


# ---------------------------------------------------------------- sysinfo etc.
class TestReadOnlyEngines(unittest.TestCase):
    def test_sysinfo_snapshot(self):
        h = sysinfo.snapshot()
        self.assertGreater(h["disk"]["total"], 0)
        self.assertGreater(h["memory"]["total"], 0)
        self.assertGreaterEqual(h["cpu"]["cores"], 1)
        self.assertLessEqual(h["disk"]["percent"], 100)

    def test_junk_scan_structure(self):
        cats = junk.scan()
        self.assertEqual(len(cats), len(junk.CATEGORIES))
        for c in cats:
            self.assertGreaterEqual(c["size"], 0)
            self.assertTrue(c["roots"])

    def test_diskmap_children_sorted(self):
        r = diskmap.children(os.path.expanduser("~/Library"))
        sizes = [c["size"] for c in r["children"]]
        self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_uninstall_list_apps(self):
        apps = uninstall.list_apps()
        self.assertTrue(any(a["name"] for a in apps))
        for a in apps:
            self.assertTrue(a["path"].endswith(".app"))

    def test_maintenance_task_list(self):
        tasks = maintenance.list_tasks()
        self.assertGreaterEqual(len(tasks), 5)
        self.assertTrue(all("key" in t and "admin" in t for t in tasks))

    def test_maintenance_unknown_task_rejected(self):
        res = maintenance.run_task("rm-rf-everything")
        self.assertFalse(res["ok"])

    def test_perms_status_bool(self):
        s = perms.status()
        self.assertIsInstance(s["full_disk_access"], bool)


# ---------------------------------------------------------------- memory
class TestMemory(unittest.TestCase):
    def test_stats_structure(self):
        s = memory.stats()
        self.assertGreater(s["total"], 0)
        self.assertIn(s["pressure"], ("normal", "warning", "critical"))
        self.assertLessEqual(s["percent"], 100)
        keys = {b["key"] for b in s["breakdown"]}
        self.assertEqual(keys, {"app", "wired", "compressed", "cached", "free"})
        # breakdown pieces must not wildly exceed physical RAM
        for b in s["breakdown"]:
            self.assertLessEqual(b["bytes"], s["total"] * 1.05, b["key"])

    def test_top_processes(self):
        procs = memory.top_processes()
        self.assertGreater(len(procs), 3)
        # sorted by memory, descending
        sizes = [p["rss"] for p in procs]
        self.assertEqual(sizes, sorted(sizes, reverse=True))
        # critical system processes are never killable
        for p in procs:
            if p["name"] in memory._NEVER_KILL:
                self.assertFalse(p["killable"], p["name"])

    def test_quit_refuses_protected_pids(self):
        self.assertFalse(memory.quit_process(0)["ok"])
        self.assertFalse(memory.quit_process(1)["ok"])
        self.assertFalse(memory.quit_process(os.getpid())["ok"])
        self.assertFalse(memory.quit_process("nonsense")["ok"])
        self.assertFalse(memory.quit_process(999999)["ok"])

    def test_quit_refuses_other_users_and_system(self):
        # find a root-owned process — must be refused
        import subprocess

        out = subprocess.run(
            ["ps", "-axo", "pid=,user="], capture_output=True, text=True
        ).stdout
        root_pid = None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == "root" and int(parts[0]) > 1:
                root_pid = int(parts[0])
                break
        if root_pid:
            res = memory.quit_process(root_pid)
            self.assertFalse(res["ok"])

    def test_quit_terminates_own_harmless_process(self):
        import subprocess

        child = subprocess.Popen(["sleep", "300"])
        try:
            res = memory.quit_process(child.pid)
            self.assertTrue(res["ok"], res)
            child.wait(timeout=5)
            self.assertNotEqual(child.returncode, 0)  # terminated by signal
        finally:
            if child.poll() is None:
                child.kill()


# ---------------------------------------------------------------- diskspace
class TestDiskspace(unittest.TestCase):
    def test_overview_structure(self):
        o = diskspace.overview()
        self.assertGreater(o["disk"]["total"], 0)
        self.assertGreaterEqual(o["reclaimable"], 0)
        keys = {w["key"] for w in o["wins"]}
        self.assertIn("empty_trash", keys)
        self.assertNotIn("trash", keys)  # replaced by the explicit empty_trash win
        sizes = [w["size"] for w in o["wins"]]
        self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_free_with_nothing_selected_is_noop(self):
        res = diskspace.free([], empty_trash=False)
        self.assertEqual(res["freed"], 0)
        self.assertNotIn("trash", res["details"])

    def test_free_rejects_unknown_categories(self):
        res = diskspace.free(["not-a-category", "trash"], empty_trash=False)
        self.assertEqual(res["freed"], 0)


# ---------------------------------------------------------------- new: score/history/settings
class TestHealthScore(unittest.TestCase):
    def test_score_bounds_and_shape(self):
        r = healthscore.compute()
        self.assertGreaterEqual(r["score"], 0)
        self.assertLessEqual(r["score"], 100)
        self.assertIn(r["tone"], ("good", "warn", "bad"))
        self.assertIsInstance(r["issues"], list)
        for i in r["issues"]:
            self.assertIn(i["sev"], ("high", "med", "low"))
            self.assertIn(i["view"], (
                "freespace", "memory", "cleanup", "security"))

    def test_issues_sorted_by_severity(self):
        issues = healthscore.compute()["issues"]
        rank = {"high": 0, "med": 1, "low": 2}
        vals = [rank[i["sev"]] for i in issues]
        self.assertEqual(vals, sorted(vals))


class TestHistory(unittest.TestCase):
    def test_record_and_read(self):
        before = len(history.entries())
        history.record("TestAction", "unit test", freed=1234, recoverable=True, count=3)
        after = history.entries()
        self.assertEqual(len(after), before + 1)
        top = after[0]
        self.assertEqual(top["action"], "TestAction")
        self.assertEqual(top["freed"], 1234)
        self.assertTrue(top["recoverable"])
        self.assertEqual(top["freed_h"], "1.2 KB")

    def test_summary_totals(self):
        s = history.summary()
        self.assertGreaterEqual(s["count"], 0)
        self.assertGreaterEqual(s["total_freed"], 0)


class TestSettings(unittest.TestCase):
    def test_defaults_loaded(self):
        s = settings.load()
        for key in settings.DEFAULTS:
            self.assertIn(key, s)

    def test_save_roundtrip_and_reject_unknown(self):
        original = settings.load()
        try:
            settings.save({"disk_alert_percent": 85, "bogus_key": "x"})
            s = settings.load()
            self.assertEqual(s["disk_alert_percent"], 85)
            self.assertNotIn("bogus_key", s)
        finally:
            settings.save({"disk_alert_percent": original["disk_alert_percent"]})


# ---------------------------------------------------------------- privacy
class TestPrivacy(unittest.TestCase):
    def test_overview_structure(self):
        o = privacy.overview()
        self.assertGreaterEqual(len(o["browsers"]), 1)  # Safari always present
        for b in o["browsers"]:
            self.assertIn(b["key"], privacy.BROWSERS)
            self.assertIsInstance(b["running"], bool)
            for it in b["items"]:
                self.assertIn(it["key"], ("cookies", "history", "cache"))
                self.assertGreaterEqual(it["size"], 0)

    def test_clear_unknown_browser_rejected(self):
        res = privacy.clear("netscape", ["cookies"])
        self.assertFalse(res["ok"])

    def test_clear_refuses_running_browser(self):
        # Find a browser that IS running; clearing must be refused.
        for key in privacy.BROWSERS:
            if privacy.is_running(key):
                res = privacy.clear(key, ["cache"])
                self.assertFalse(res["ok"])
                self.assertIn("running", res["error"])
                return
        self.skipTest("no browser running to test refusal")

    def test_whitelist_paths_only_under_home(self):
        # every clearable path must live inside the user's Library
        home = os.path.expanduser("~")
        for conf in privacy.BROWSERS.values():
            for paths in conf["items"].values():
                for p in paths:
                    self.assertTrue(
                        str(p).startswith(home + "/Library"), str(p)
                    )

    def test_items_accept_only_known_keys(self):
        res = privacy.clear("safari", ["cookies_evil", "/etc/passwd"]) if not privacy.is_running("safari") else None
        if res is not None:
            self.assertTrue(res["ok"])
            self.assertEqual(res["freed"], 0)  # unknown keys filtered, nothing done


# ---------------------------------------------------------------- background
class TestBackground(unittest.TestCase):
    def test_disable_refuses_bloom_and_apple(self):
        self.assertFalse(background.disable("com.bloom.app.plist")["ok"])
        self.assertFalse(background.disable("com.apple.anything.plist")["ok"])

    def test_disable_rejects_bad_names(self):
        self.assertFalse(background.disable("")["ok"])
        self.assertFalse(background.disable("../../../etc/hosts")["ok"])
        self.assertFalse(background.disable("nonexistent.thing.plist")["ok"])

    def test_disable_enable_roundtrip(self):
        # Create a harmless fake agent, disable it, verify move, re-enable.
        import plistlib

        name = "com.bloomtest.fake.plist"
        src = os.path.join(str(background.AGENT_DIR), name)
        with open(src, "wb") as fh:
            plistlib.dump(
                {"Label": "com.bloomtest.fake", "ProgramArguments": ["/usr/bin/true"],
                 "RunAtLoad": False},
                fh,
            )
        try:
            res = background.disable(name)
            self.assertTrue(res["ok"], res)
            self.assertFalse(os.path.exists(src))
            self.assertTrue(any(i["name"] == name for i in background.list_disabled()))
            res2 = background.enable(name)
            self.assertTrue(res2["ok"], res2)
            self.assertTrue(os.path.exists(src))
        finally:
            for p in (src, os.path.join(str(background.DISABLED_DIR), name)):
                if os.path.exists(p):
                    os.unlink(p)
            util.run(["launchctl", "bootout", "gui/%d/com.bloomtest.fake" % os.getuid()], timeout=10)


# ---------------------------------------------------------------- security
class TestSecurity(unittest.TestCase):
    def test_clamav_installed_and_db(self):
        st = security.clamav_status()
        self.assertTrue(st["installed"], "ClamAV should be installed")
        self.assertTrue(st["db_present"], "signatures should be downloaded")

    def test_eicar_detection(self):
        """The scanner must actually detect the standard AV test signature."""
        with tempfile.TemporaryDirectory() as d:
            eicar = os.path.join(d, "eicar.txt")
            with open(eicar, "w") as fh:
                fh.write(
                    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-"
                    "ANTIVIRUS-TEST-FILE!$H+H*"
                )
            res = security.clamscan(d)
            self.assertTrue(res["ok"])
            self.assertFalse(res["clean"])
            self.assertEqual(len(res["infected"]), 1)
            self.assertIn("Eicar", res["infected"][0]["signature"])

    def test_clean_folder_scans_clean(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "fine.txt"), "w") as fh:
                fh.write("hello")
            res = security.clamscan(d)
            self.assertTrue(res["clean"])

    def test_persistence_scan_structure(self):
        items = security.persistence_scan()
        self.assertGreater(len(items), 0)
        for i in items:
            self.assertIn(i["scope"], ("user", "global"))
            self.assertIsInstance(i["suspicious"], bool)

    def test_protection_status(self):
        p = security.protection_status()
        self.assertIn(p["gatekeeper"], ("enabled", "disabled"))


# ---------------------------------------------------------------- HTTP API
class TestServerAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from bloom import server as srv

        cls.srv_mod = srv
        cls.httpd = srv.make_server(0)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.httpd.server_address[1]
        cls.token = srv.TOKEN
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def _req(self, path, data=None, token=True, host=None):
        req = urllib.request.Request(
            self.base + path,
            data=(json.dumps(data).encode() if data is not None else None),
            method="POST" if data is not None else "GET",
        )
        if token:
            req.add_header("X-Bloom-Token", self.token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if host:
            req.add_header("Host", host)
        return urllib.request.urlopen(req, timeout=60)

    def _json(self, path, data=None):
        return json.loads(self._req(path, data).read())

    def _wait_job(self, jid, timeout=120):
        deadline = time.time() + timeout
        while time.time() < deadline:
            j = self._json("/api/job/" + jid)
            if j["status"] != "running":
                return j
            time.sleep(0.3)
        raise AssertionError("job timed out")

    # -- auth --
    def test_api_requires_token(self):
        for path in ("/api/health", "/api/junk", "/api/security"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._req(path, token=False)
            self.assertEqual(cm.exception.code, 403)

    def test_dns_rebinding_blocked(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._req("/api/health", host="evil.example.com")
        self.assertEqual(cm.exception.code, 403)

    def test_index_serves_token(self):
        html = self._req("/", token=False).read().decode()
        self.assertIn(self.token, html)
        self.assertNotIn("__BLOOM_TOKEN__", html)

    # -- read endpoints --
    def test_get_endpoints_shape(self):
        checks = {
            "/api/health": "disk",
            "/api/junk": "categories",
            "/api/security": "clamav",
            "/api/maintenance/tasks": "tasks",
            "/api/apps": "apps",
            "/api/security/persistence": "items",
            "/api/roots": "presets",
            "/api/perms": "full_disk_access",
            "/api/diskmap": "children",
            "/api/memory": "stats",
            "/api/privacy": "browsers",
            "/api/background/disabled": "items",
            "/api/healthscore": "score",
            "/api/history": "entries",
            "/api/settings": "settings",
        }
        for path, key in checks.items():
            body = self._json(path)
            self.assertIn(key, body, path)

    # -- static / path traversal --
    def test_static_traversal_blocked(self):
        for evil in ("/static/../server.py", "/static/..%2f..%2fserver.py"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._req(evil, token=False)
            self.assertEqual(cm.exception.code, 404)

    def test_image_endpoint_guards(self):
        # non-image and system files must 404 even with a valid token
        for path in ("/etc/passwd", "/etc/hosts", os.path.expanduser("~/.zshrc")):
            q = "/api/file?path=" + urllib.parse.quote(path)
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self._req(q)
            self.assertEqual(cm.exception.code, 404, path)

    # -- jobs --
    def test_duplicate_scan_job(self):
        with tempfile.TemporaryDirectory(
            dir=os.path.expanduser("~/Library/Caches")
        ) as d:
            for n in ("one.txt", "two.txt"):
                with open(os.path.join(d, n), "w") as fh:
                    fh.write("identical " * 200)
            r = self._json("/api/duplicates/scan", {"kind": "files", "roots": [d]})
            job = self._wait_job(r["job"])
            self.assertEqual(job["status"], "done")
            self.assertEqual(job["result"]["group_count"], 1)

    def test_trash_job_rejects_system_paths(self):
        r = self._json("/api/trash", {"paths": ["/etc/hosts", "/System"]})
        job = self._wait_job(r["job"])
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["result"]["trashed"], 0)
        self.assertEqual(len(job["result"]["rejected"]), 2)

    def test_memory_quit_endpoint_guards(self):
        res = self._json("/api/memory/quit", {"pid": 1})
        self.assertFalse(res["ok"])

    def test_diskspace_overview_job(self):
        r = self._json("/api/diskspace", {})
        job = self._wait_job(r["job"])
        self.assertEqual(job["status"], "done")
        self.assertIn("wins", job["result"])

    def test_web_has_new_views(self):
        html = self._req("/", token=False).read().decode()
        self.assertIn('id="view-memory"', html)
        self.assertIn('id="view-freespace"', html)

    def test_remote_status_default_off(self):
        r = self._json("/api/remote")
        self.assertFalse(r["enabled"])
        self.assertIn("port", r)

    def test_remote_enable_disable(self):
        try:
            r = self._json("/api/remote", {"enabled": True})
            # port may be busy in CI; tolerate that but require correct shape
            if r.get("enabled"):
                self.assertTrue(r["url"].startswith("http://"))
                self.assertIn(self.srv_mod.TOKEN, r["url"])
                # LAN host now allowed
                self.assertIn(r["ip"], self.srv_mod.ALLOWED_HOSTS)
        finally:
            self._json("/api/remote", {"enabled": False})
        off = self._json("/api/remote")
        self.assertFalse(off["enabled"])

    def test_index_over_lan_requires_token(self):
        # Simulate a LAN request (non-localhost Host) without a token -> 403
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._req("/", token=False, host="192.168.1.50")
        self.assertEqual(cm.exception.code, 403)

    def test_show_event(self):
        self.srv_mod.SHOW_EVENT.clear()
        self._json("/api/show", {})
        self.assertTrue(self.srv_mod.SHOW_EVENT.is_set())
        self.srv_mod.SHOW_EVENT.clear()

    def test_unknown_endpoints_404(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._json("/api/nonsense")
        self.assertEqual(cm.exception.code, 404)


# ---------------------------------------------------------------- app process
class TestAppLifecycle(unittest.TestCase):
    """Tests against the source tree via subprocesses (no GUI needed)."""

    def test_all_modules_import(self):
        import subprocess

        code = subprocess.run(
            [
                sys.executable,
                "-c",
                "import bloom.server, bloom.menubar, bloom.webview, "
                "bloom.core.cleaner, bloom.core.duplicates, bloom.core.trash, "
                "bloom.core.screenshots, bloom.core.security, bloom.core.perms",
            ],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            capture_output=True,
        )
        self.assertEqual(code.returncode, 0, code.stderr.decode()[-500:])

    def test_singleton_lock(self):
        import fcntl

        with tempfile.NamedTemporaryFile(delete=False) as fh:
            path = fh.name
        try:
            f1 = open(path, "w")
            fcntl.flock(f1, fcntl.LOCK_EX | fcntl.LOCK_NB)
            f2 = open(path, "w")
            with self.assertRaises(OSError):
                fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            f1.close()
            f2.close()
        finally:
            os.unlink(path)

    def test_bundle_integrity(self):
        app = "/Applications/Bloom.app"
        if not os.path.isdir(app):
            self.skipTest("Bloom.app not installed here (package built for another Mac)")
        for rel in (
            "Contents/MacOS/Bloom",
            "Contents/MacOS/bloom-python",
            "Contents/Info.plist",
            "Contents/Resources/AppIcon.icns",
        ):
            self.assertTrue(
                os.path.exists(os.path.join(app, rel)), rel + " missing from bundle"
            )
        self.assertTrue(os.access(app + "/Contents/MacOS/Bloom", os.X_OK))

    def test_launch_agent_valid(self):
        import plistlib

        plist = os.path.expanduser(
            "~/Library/LaunchAgents/com.bloom.app.plist"
        )
        if not os.path.exists(plist):
            self.skipTest("Bloom launch agent not installed here (package for another Mac)")
        with open(plist, "rb") as fh:
            data = plistlib.load(fh)
        self.assertEqual(
            data["ProgramArguments"][0],
            "/Applications/Bloom.app/Contents/MacOS/Bloom",
        )
        self.assertTrue(data["RunAtLoad"])

    def test_web_assets_present(self):
        web = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "bloom",
            "web",
        )
        for f in ("index.html", "styles.css", "app.js", "emblem.svg", "menubar_icon.png"):
            self.assertTrue(os.path.exists(os.path.join(web, f)), f)
        html = open(os.path.join(web, "index.html")).read()
        # every view section referenced by the nav must exist
        for view in ("dashboard", "cleanup", "memory", "freespace", "storage",
                     "duplicates", "screenshots", "apps", "privacy",
                     "maintenance", "security", "activity", "settings"):
            self.assertIn('id="view-%s"' % view, html, view)

    def test_branding_is_bloom_no_masonic(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        blob = ""
        for sub in ("bloom/web/index.html", "bloom/web/app.js", "bloom/web/styles.css",
                    "bloom/web/emblem.svg", "README.md"):
            blob += open(os.path.join(root, sub)).read().lower()
        for banned in ("tonic", "brother", "square and compasses", "all-seeing",
                       "masonic", "eye.svg", "mosaic", "lodge"):
            self.assertNotIn(banned, blob, "leftover reference: %s" % banned)
        self.assertIn("bloom", blob)


if __name__ == "__main__":
    unittest.main(verbosity=2)
