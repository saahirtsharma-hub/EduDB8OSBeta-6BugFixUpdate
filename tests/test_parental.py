"""Tests for EDU Mode parental controls (xshelld + xproxy).

Run from the repo root:  python3 -m unittest discover -s tests -v
No root, GTK or network needed: everything is redirected to a temp directory.
"""
import http.client
import importlib.machinery
import importlib.util
import json
import os
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace

BIN = os.path.join(os.path.dirname(__file__), "..", "live-build", "config", "includes.chroot", "usr", "local", "bin")
TMP = tempfile.mkdtemp(prefix="edudb8os-test-")
ENV = {
    "XSHELL_UPDATE_ROOT": os.path.join(TMP, "root"),
    "XSHELL_EDUCFG": os.path.join(TMP, "edu.json"),
    "XSHELL_ACC": os.path.join(TMP, "account.json"),
    "XSHELL_USAGE": os.path.join(TMP, "usage.json"),
    "XSHELL_PROXYLOG": os.path.join(TMP, "proxy.log"),
    "XSHELL_NO_APPLY": "1",
    "XSHELL_NO_CHPASSWD": "1",
    "XSHELL_PORT": "18081",
    "XSHELL_DRY": "1",                      # the API tests must never really power the machine off
    "XSHELL_TODOS": os.path.join(TMP, "todos.json"),
    "XSHELL_DEBDIRS": os.path.join(TMP, "dl"),
    "XSHELL_APPLIMITS": os.path.join(TMP, "applimits.json"),
    "XSHELL_APPUSE": os.path.join(TMP, "appusage.json"),
    "XPROXY_CONF": os.path.join(TMP, "none.conf"),
    "XPROXY_MODE_FILE": os.path.join(TMP, "mode"),
    "XPROXY_EXTRA": os.path.join(TMP, "root", "etc", "xfceproxy", "extra-allow"),
    "XPROXY_EXTRA_BLOCK": os.path.join(TMP, "root", "etc", "xfceproxy", "extra-block"),
}
os.environ.update(ENV)


def load(name):
    path = os.path.abspath(os.path.join(BIN, name))
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


xd = load("xshelld")
wb = load("xshell-winbar")
xp = load("xproxy")
xd.time.sleep = lambda *_: None          # no 1 second penalty in tests


def hm(h, m=0):
    return SimpleNamespace(tm_hour=h, tm_min=m)


def reset():
    for f in (ENV["XSHELL_EDUCFG"], ENV["XSHELL_USAGE"], ENV["XSHELL_PROXYLOG"], ENV["XSHELL_APPLIMITS"], ENV["XSHELL_APPUSE"]):
        if os.path.exists(f):
            os.remove(f)
    xd._fail.update(n=0, until=0.0)


class Bedtime(unittest.TestCase):
    def test_disabled_always_open(self):
        self.assertTrue(xd.in_hours({}, hm(3)))

    def test_daytime_window(self):
        cfg = {"hours": {"enabled": True, "start": "07:00", "end": "20:00"}}
        self.assertTrue(xd.in_hours(cfg, hm(7, 0)))
        self.assertTrue(xd.in_hours(cfg, hm(19, 59)))
        self.assertFalse(xd.in_hours(cfg, hm(20, 0)))
        self.assertFalse(xd.in_hours(cfg, hm(6, 59)))

    def test_window_crossing_midnight(self):
        cfg = {"hours": {"enabled": True, "start": "14:00", "end": "02:00"}}
        self.assertTrue(xd.in_hours(cfg, hm(23)))
        self.assertTrue(xd.in_hours(cfg, hm(1, 30)))
        self.assertFalse(xd.in_hours(cfg, hm(8)))

    def test_garbage_times_fall_back_to_defaults(self):
        h = xd.hours_cfg({"hours": {"enabled": True, "start": "99:99", "end": "x"}})
        self.assertEqual((h["start"], h["end"]), ("07:00", "20:00"))


class Limits(unittest.TestCase):
    def setUp(self):
        reset()

    def test_weekday_weekend_and_legacy(self):
        self.assertEqual(xd.base_limit({}, False), 45)
        self.assertEqual(xd.base_limit({"limit": 60}, True), 60)
        cfg = {"limit_weekday": 30, "limit_weekend": 90}
        self.assertEqual((xd.base_limit(cfg, False), xd.base_limit(cfg, True)), (30, 90))

    def test_limits_are_clamped(self):
        self.assertTrue(xd.parent_action("limits", {"weekday": 9999, "weekend": -5}))
        cfg = xd.jload(ENV["XSHELL_EDUCFG"], {})
        self.assertEqual((cfg["limit_weekday"], cfg["limit_weekend"]), (300, 0))
        self.assertFalse(xd.parent_action("limits", "nope"))

    def test_bonus_adds_up_caps_and_clears(self):
        xd.parent_action("bonus", 15)
        xd.parent_action("bonus", 30)
        cfg = xd.jload(ENV["XSHELL_EDUCFG"], {})
        self.assertEqual(xd.bonus_today(cfg), 45)
        for _ in range(5):
            xd.parent_action("bonus", 120)
        self.assertEqual(xd.bonus_today(xd.jload(ENV["XSHELL_EDUCFG"], {})), 240)
        xd.parent_action("bonus", 0)
        self.assertEqual(xd.bonus_today(xd.jload(ENV["XSHELL_EDUCFG"], {})), 0)

    def test_old_bonus_does_not_count(self):
        cfg = {"bonus": {"date": "2000-01-01", "min": 90}}
        self.assertEqual(xd.bonus_today(cfg), 0)

    def test_hours_validation(self):
        self.assertFalse(xd.parent_action("hours", {"enabled": True, "start": "25:00", "end": "20:00"}))
        self.assertTrue(xd.parent_action("hours", {"enabled": True, "apps": True, "start": "08:30", "end": "19:45"}))
        self.assertEqual(xd.hours_cfg(xd.jload(ENV["XSHELL_EDUCFG"], {}))["end"], "19:45")


class Websites(unittest.TestCase):
    def setUp(self):
        reset()

    def listfile(self, name):
        with open(os.path.join(TMP, "root", "etc", "xfceproxy", name)) as f:
            return f.read().split()

    def test_allow_and_block_write_proxy_files(self):
        self.assertTrue(xd.parent_action("add", "WWW.Example.com"))
        self.assertTrue(xd.parent_action("block", "bad.example.org"))
        self.assertEqual(self.listfile("extra-allow"), ["example.com"])
        self.assertEqual(self.listfile("extra-block"), ["bad.example.org"])
        self.assertTrue(xd.parent_action("unblock", "bad.example.org"))
        self.assertEqual(self.listfile("extra-block"), [])

    def test_bad_hostnames_rejected(self):
        for bad in ("", "localhost", "a b.com", "http://x.com", "x.com/path", "-x.com", "x;rm -rf /.com"):
            self.assertFalse(xd.parent_action("block", bad), bad)

    def test_unknown_action_rejected(self):
        self.assertFalse(xd.parent_action("format-disk", "x"))


class Apps(unittest.TestCase):
    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications")
        os.makedirs(self.d, exist_ok=True)
        for n, name in (("game.desktop", "Fun Game"), ("chat.desktop", "Chat")):
            with open(os.path.join(self.d, n), "w") as f:
                f.write(f"[Desktop Entry]\nType=Application\nName={name}\nExec={n[:-8]}\n")
        xd.save_acc({"name": "kid", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []

    def tearDown(self):
        xd.glob.glob = self.orig

    def test_hidden_apps_leave_child_list_but_stay_for_parent(self):
        self.assertEqual({a["id"] for a in xd.apps()}, {"game.desktop", "chat.desktop"})
        self.assertTrue(xd.parent_action("hide", "chat.desktop"))
        self.assertEqual({a["id"] for a in xd.apps()}, {"game.desktop"})
        parent = {a["id"]: a["hidden"] for a in xd.apps(parent=True)}
        self.assertEqual(parent, {"game.desktop": False, "chat.desktop": True})
        self.assertTrue(xd.parent_action("show", "chat.desktop"))
        self.assertEqual(len(xd.apps()), 2)

    def test_bad_desktop_id_rejected(self):
        self.assertFalse(xd.parent_action("hide", "../../etc/passwd"))
        self.assertFalse(xd.parent_action("hide", "x.desktop; rm"))

    def test_installs_toggle(self):
        self.assertTrue(xd.installs_allowed())
        xd.parent_action("installs", False)
        self.assertFalse(xd.installs_allowed())


class Lockout(unittest.TestCase):
    def setUp(self):
        reset()
        salt = "ab" * 16
        xd.save_acc({"name": "p", "mode": "edu", "salt": salt, "hash": xd.hash_pw("right-pass", salt)})

    def test_five_wrong_tries_lock_even_the_right_password(self):
        for _ in range(4):
            self.assertEqual(xd.check_pw("wrong"), (False, False))
        self.assertEqual(xd.check_pw("wrong"), (False, True))
        self.assertEqual(xd.check_pw("right-pass"), (False, True))
        xd._fail["until"] = time.time() - 1          # five minutes pass
        self.assertEqual(xd.check_pw("right-pass"), (True, False))

    def test_success_resets_counter(self):
        for _ in range(3):
            xd.check_pw("wrong")
        self.assertTrue(xd.check_pw("right-pass")[0])
        self.assertEqual(xd._fail["n"], 0)


class Activity(unittest.TestCase):
    def test_summary_counts_hosts_not_paths(self):
        reset()
        d = time.strftime("%Y-%m-%d")
        lines = [f"{d} 10:00:00 127.0.0.1 CONNECT www.khanacademy.org:443",
                 f"{d} 10:00:05 127.0.0.1 CONNECT www.khanacademy.org:443",
                 f"{d} 10:01:00 127.0.0.1 GET example.com/secret/page?q=1",
                 f"{d} 10:02:00 127.0.0.1 BLOCK games.example:443",
                 f"{d} 10:02:01 127.0.0.1 APP home /",
                 f"{d} 10:02:02 127.0.0.1 ERROR OSError()",
                 f"2001-01-01 10:00:00 127.0.0.1 CONNECT old.example:443"]
        with open(ENV["XSHELL_PROXYLOG"], "w") as f:
            f.write("\n".join(lines) + "\n")
        r = xd.activity_summary()
        self.assertTrue(r["available"])
        self.assertEqual(r["visited"][0], {"host": "www.khanacademy.org", "n": 2})
        self.assertIn({"host": "example.com", "n": 1}, r["visited"])
        self.assertEqual(r["blocked"], [{"host": "games.example", "n": 1}])
        self.assertNotIn("secret", json.dumps(r))
        self.assertNotIn("old.example", json.dumps(r))

    def test_missing_log(self):
        reset()
        self.assertFalse(xd.activity_summary()["available"])


class Proxy(unittest.TestCase):
    def setUp(self):
        reset()
        xp.EDU_ALLOW = ["wikipedia.org", "*.wikipedia.org", "khanacademy.org", "*.khanacademy.org"]
        os.makedirs(os.path.dirname(ENV["XPROXY_EXTRA"]), exist_ok=True)
        for f in (ENV["XPROXY_EXTRA"], ENV["XPROXY_EXTRA_BLOCK"]):
            open(f, "w").close()
        with open(ENV["XPROXY_MODE_FILE"], "w") as f:
            f.write("edu\n")

    def test_edu_allows_list_and_blocks_rest(self):
        self.assertFalse(xp.edu_blocked("en.wikipedia.org"))
        self.assertTrue(xp.edu_blocked("youtube.com"))

    def test_parent_allow(self):
        with open(ENV["XPROXY_EXTRA"], "w") as f:
            f.write("example.com\n")
        self.assertFalse(xp.edu_blocked("www.example.com"))

    def test_parent_block_beats_allow_and_covers_subdomains(self):
        with open(ENV["XPROXY_EXTRA_BLOCK"], "w") as f:
            f.write("wikipedia.org\n")
        self.assertTrue(xp.edu_blocked("en.wikipedia.org"))
        self.assertTrue(xp.edu_blocked("wikipedia.org"))
        self.assertFalse(xp.edu_blocked("khanacademy.org"))

    def test_work_mode_ignores_everything(self):
        with open(ENV["XPROXY_MODE_FILE"], "w") as f:
            f.write("work\n")
        with open(ENV["XPROXY_EXTRA_BLOCK"], "w") as f:
            f.write("wikipedia.org\n")
        self.assertFalse(xp.edu_blocked("youtube.com"))
        self.assertFalse(xp.edu_blocked("wikipedia.org"))

    def test_log_rotates(self):
        xp.LOG = os.path.join(TMP, "rot.log")
        xp.LOG_MAX = 100
        open(xp.LOG, "w").write("x" * 500)
        xp.log("hello")
        self.assertTrue(os.path.exists(xp.LOG + ".1"))
        self.assertIn("hello", open(xp.LOG).read())


class AppLimits(unittest.TestCase):
    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications2")
        os.makedirs(self.d, exist_ok=True)
        for n, name, extra in (("foot.desktop", "Terminal", "Exec=foot\n"), ("game.desktop", "Fun Game", "Exec=/usr/bin/fungame %U\nStartupWMClass=FunGame\n")):
            with open(os.path.join(self.d, n), "w") as f:
                f.write(f"[Desktop Entry]\nType=Application\nName={name}\n{extra}")
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []
        xd._didx = (0.0, {})
        xd.save_acc({"name": "u", "mode": "work", "salt": "00" * 16, "hash": "x"})

    def tearDown(self):
        xd.glob.glob = self.orig
        xd._didx = (0.0, {})

    def win(self, app, focused=True):
        return {"app": app, "pid": 1, "focused": focused}

    def test_index_candidates(self):
        idx = xd.desktop_index()
        self.assertEqual(idx["game.desktop"]["cands"], {"game", "fungame"})
        self.assertIn("foot", idx["foot.desktop"]["cands"])

    def test_set_remove_validate(self):
        self.assertTrue(xd.applimit_action("work", "set", {"id": "foot.desktop", "min": 20}))
        self.assertEqual(xd.app_limits("work"), {"foot.desktop": 20})
        self.assertEqual(xd.app_limits("edu"), {})                     # limits are per mode
        for bad in ({"id": "nope.desktop", "min": 5}, {"id": "../x.desktop", "min": 5}, {"id": "foot.desktop", "min": "x"}, "foot.desktop"):
            self.assertFalse(xd.applimit_action("work", "set", bad), bad)
        self.assertTrue(xd.applimit_action("work", "remove", "foot.desktop"))
        self.assertEqual(xd.app_limits("work"), {})

    def test_only_focused_time_counts_and_app_is_closed_at_limit(self):
        idx, lim, u = xd.desktop_index(), {"game.desktop": 1}, {"date": "x", "sec": {}}
        doomed, changed = xd.enforce_app_limits(lim, [self.win("FunGame", False)], 10, idx, u)
        self.assertEqual((doomed, changed, u["sec"]), ([], False, {}))   # open but not in use: no time used
        for _ in range(5):
            doomed, _ = xd.enforce_app_limits(lim, [self.win("FunGame")], 10, idx, u)
        self.assertEqual(u["sec"]["game.desktop"], 50)
        self.assertEqual(doomed, [])
        doomed, _ = xd.enforce_app_limits(lim, [self.win("FunGame"), self.win("foot", False)], 10, idx, u)
        self.assertEqual([w["app"] for w in doomed], ["FunGame"])         # only that app, not others

    def test_zero_minutes_blocks_all_day(self):
        doomed, _ = xd.enforce_app_limits({"foot.desktop": 0}, [self.win("foot", False)], 5, xd.desktop_index(), {"date": "x", "sec": {}})
        self.assertEqual(len(doomed), 1)

    def test_usage_resets_on_new_day(self):
        xd.jsave(ENV["XSHELL_APPUSE"], {"date": "2000-01-01", "sec": {"foot.desktop": 999}})
        self.assertEqual(xd.app_usage()["sec"], {})

    def test_state_lists_choices_without_limited_apps(self):
        xd.applimit_action("work", "set", {"id": "foot.desktop", "min": 10})
        st = xd.applimits_state("work")
        self.assertEqual([x["id"] for x in st["limits"]], ["foot.desktop"])
        self.assertNotIn("foot.desktop", [c["id"] for c in st["choices"]])


class DebInstall(unittest.TestCase):
    def setUp(self):
        self.dl = ENV["XSHELL_DEBDIRS"]
        os.makedirs(self.dl, exist_ok=True)

    def build(self, name, arch="all", pkg="hello-test"):
        import subprocess
        root = os.path.join(TMP, "pkgroot-" + name)
        os.makedirs(os.path.join(root, "DEBIAN"), exist_ok=True)
        with open(os.path.join(root, "DEBIAN", "control"), "w") as f:
            f.write(f"Package: {pkg}\nVersion: 1.2\nArchitecture: {arch}\nMaintainer: t <t@example.com>\nDescription: A test package\n more detail\n")
        out = os.path.join(self.dl, name)
        subprocess.run(["dpkg-deb", "--build", root, out], check=True, capture_output=True)
        return out

    def test_list_and_info(self):
        p = self.build("good.deb")
        open(os.path.join(self.dl, "notes.txt"), "w").close()
        names = [x["name"] for x in xd.list_debs()]
        self.assertIn("good.deb", names)
        self.assertNotIn("notes.txt", names)
        i = xd.deb_info(p)
        self.assertTrue(i["ok"] and i["arch_ok"])
        self.assertEqual((i["package"], i["version"], i["desc"]), ("hello-test", "1.2", "A test package"))

    def test_wrong_architecture_is_flagged(self):
        native = xd.deb_info(self.build("native.deb"))["native"]
        other = "arm64" if native != "arm64" else "amd64"
        i = xd.deb_info(self.build("other.deb", arch=other))
        self.assertTrue(i["ok"])
        self.assertFalse(i["arch_ok"])

    def test_invalid_file_is_rejected(self):
        bad = os.path.join(self.dl, "broken.deb")
        with open(bad, "w") as f:
            f.write("not a deb")
        self.assertFalse(xd.deb_info(bad)["ok"])

    def test_only_listed_files_can_be_installed(self):
        p = self.build("ok.deb")
        self.assertEqual(xd.safe_deb(p), os.path.realpath(p))
        for bad in ("/etc/passwd", "/var/cache/apt/archives/x.deb", "", None, 5, self.dl + "/../" + os.path.basename(TMP) + "/nothing.deb"):
            self.assertIsNone(xd.safe_deb(bad), bad)

    def test_symlinks_are_not_listed_or_followed(self):
        p = self.build("real.deb")
        link = os.path.join(self.dl, "link.deb")
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(p, link)
        self.assertNotIn("link.deb", [x["name"] for x in xd.list_debs()])
        outside = os.path.join(TMP, "outside.deb")
        open(outside, "w").close()
        evil = os.path.join(self.dl, "evil.deb")
        if os.path.lexists(evil):
            os.remove(evil)
        os.symlink(outside, evil)
        self.assertIsNone(xd.safe_deb(evil))


class Productivity(unittest.TestCase):
    def test_calculator_basics(self):
        for expr, want in (("2+2", "4"), ("(12 + 8) * 3", "60"), ("2^10", "1024"), ("sqrt(81)", "9"), ("10/4", "2.5"),
                           ("7 // 2", "3"), ("-3 + +5", "2"), ("round(2.567, 1)", "2.6"), ("max(3, 9, 4)", "9"), ("pi * 2", "6.28318530718"),
                           ("6 × 7", "42"), ("9 ÷ 3", "3")):
            self.assertEqual(xd.safe_calc(expr), want, expr)

    def test_calculator_refuses_code_and_junk(self):
        for bad in ("__import__('os').system('id')", "open('/etc/passwd')", "().__class__", "[1,2]", "'a'*5", "x+1", "lambda: 1",
                    "2 ** 99999999", "9**9**9**9", "1/0", "sqrt(-1)", "", "   ", "1 +", "a" * 300, "True + 1", "1e999 * 1e999",
                    "abs(1, key=2)", "print(1)", "2 if 1 else 3", "(1).real"):
            self.assertIsNone(xd.safe_calc(bad), bad)

    def test_todos_are_cleaned(self):
        raw = [{"text": "  Buy milk  ", "done": 1}, {"text": "", "done": False}, {"text": 5}, "x", {"text": "y" * 500}] + [{"text": "t"}] * 300
        out = xd.clean_todos(raw)
        self.assertEqual(out[0], {"text": "Buy milk", "done": True})
        self.assertEqual(len(out[1]["text"]), 200)
        self.assertEqual(len(out), 200)
        self.assertEqual(xd.clean_todos("nope"), [])

    def test_catalog_is_sane(self):
        names = [n for apps_ in xd.WORK_CATALOG.values() for n, _ in apps_]
        self.assertEqual(len(names), len(set(names)))                  # no package listed twice
        for n in names:
            self.assertTrue(xd.PKG.match(n), n)
        self.assertEqual(xd.catalog_names(), set(names))

    def test_catalog_marks_installed_and_follows_mode(self):
        reset()
        work = xd.catalog(False, {"vlc"})
        flat = {a["name"]: a["installed"] for c in work for a in c["apps"]}
        self.assertTrue(flat["vlc"])
        self.assertFalse(flat["gimp"])
        edu = xd.catalog(True, set())
        self.assertEqual([c["name"] for c in edu], ["Learning and creativity"])
        self.assertEqual({a["name"] for a in edu[0]["apps"]}, set(xd.EDU_PKGS))
        xd.parent_action("installs", False)                              # parent turned installs off: nothing to browse
        self.assertEqual(xd.catalog(True, set()), [])

    def test_installed_pkgs_reads_dpkg(self):
        got = xd.installed_pkgs(["bash", "definitely-not-a-package-zz"])
        self.assertIn("bash", got)
        self.assertNotIn("definitely-not-a-package-zz", got)


class SoftwareStore(unittest.TestCase):
    ROOT = os.path.join(os.path.dirname(__file__), "..", "live-build", "config")

    def setUp(self):
        reset()
        self.d = os.path.join(TMP, "applications3")
        os.makedirs(self.d, exist_ok=True)
        for n, name in (("org.gnome.Software.desktop", "Software"), ("org.kde.discover.desktop", "Discover"), ("fun.desktop", "Fun")):
            with open(os.path.join(self.d, n), "w") as f:      # deliberately no 'System' category, so only the explicit block can hide them
                f.write(f"[Desktop Entry]\nType=Application\nName={name}\nExec=x\nCategories=GNOME;GTK;\n")
        self.orig = xd.glob.glob
        xd.glob.glob = lambda pat: [os.path.join(self.d, f) for f in sorted(os.listdir(self.d))] if "/usr/share/applications" in pat else []

    def tearDown(self):
        xd.glob.glob = self.orig

    def test_store_apps_hidden_in_edu_but_shown_in_work(self):
        xd.save_acc({"name": "k", "mode": "edu", "salt": "00" * 16, "hash": "x"})
        self.assertEqual([a["id"] for a in xd.apps()], ["fun.desktop"])
        self.assertEqual([a["id"] for a in xd.apps(parent=True)], ["fun.desktop"])    # not even listed as an option for the parent to un-hide
        xd.save_acc({"name": "k", "mode": "work", "salt": "00" * 16, "hash": "x"})
        self.assertEqual(len(xd.apps()), 3)

    def test_software_command_is_known_and_updater_may_ship_the_polkit_rule(self):
        self.assertEqual(xd.CMDS["software"], ["gnome-software"])
        self.assertEqual(xd.target("etc/polkit-1/rules.d/49-xshell-store.rules"), ("/etc/polkit-1/rules.d/49-xshell-store.rules", 0o644))
        self.assertIsNone(xd.target("etc/polkit-1/rules.d/00-evil.rules"))

    def test_polkit_rule_only_allows_work_mode(self):
        rule = open(os.path.join(self.ROOT, "includes.chroot/etc/polkit-1/rules.d/49-xshell-store.rules")).read()
        self.assertIn('"/etc/xfceproxy/mode"', rule)
        self.assertIn('=== "work"', rule)
        self.assertIn("polkit.Result.YES", rule)
        self.assertIn("polkit.Result.NO", rule)                  # everything else, including EDU and an unreadable mode file, is refused
        self.assertEqual(rule.count("{"), rule.count("}"))
        self.assertEqual(rule.count("("), rule.count(")"))

    def test_iso_installs_the_store(self):
        pk = open(os.path.join(self.ROOT, "package-lists/store.list.chroot")).read().split()
        for need in ("gnome-software", "gnome-software-plugin-flatpak", "flatpak", "packagekit"):
            self.assertIn(need, pk)
        self.assertIn("gnome-software", xd.catalog_names())
        self.assertIn("plasma-discover", xd.catalog_names())


class WinBar(unittest.TestCase):
    """The pure logic of xshell-winbar, fed a sway-shaped tree."""

    def tree(self, closed=()):
        def view(i, pid, app, name, focused=False):
            return {"id": i, "pid": pid, "app_id": app, "name": name, "focused": focused, "nodes": [], "floating_nodes": [], "type": "floating_con" if i in (12, 14) else "con"}
        ws2 = {"type": "workspace", "name": "2", "nodes": [view(11, 111, "firefox-esr", "Scratch", True)], "floating_nodes": [view(14, 114, "foot", "term")]}
        scratch = {"type": "workspace", "name": "__i3_scratch", "nodes": [], "floating_nodes": [view(12, 112, "pcmanfm", "Files")]}
        ws1 = {"type": "workspace", "name": "1", "nodes": [view(10, 100, "xshell", "EDUDB8OS")], "floating_nodes": []}
        out = {"nodes": [{"nodes": [ws1, ws2]}, {"nodes": [scratch]}]}
        return out

    def parse(self, tree):
        return wb.parse_windows(tree, shell_check=lambda pid: pid == 100)

    def test_lists_apps_skips_shell_and_marks_minimized(self):
        w = {x["id"]: x for x in self.parse(self.tree())}
        self.assertEqual(set(w), {11, 12, 14})
        self.assertTrue(w[12]["hidden"])
        self.assertFalse(w[11]["hidden"])
        self.assertTrue(w[11]["focused"])

    def test_target_follows_focus_then_last_used(self):
        wins = self.parse(self.tree())
        self.assertEqual(wb.pick_target(wins, None), 11)
        for x in wins:
            x["focused"] = False          # the bar itself has focus now
        self.assertEqual(wb.pick_target(wins, 14), 14)
        self.assertEqual(wb.pick_target(wins, 12), 11)    # 12 is minimized, so fall back to a visible app
        self.assertIsNone(wb.pick_target([], 11))

    def test_closing_last_visible_app_returns_to_desktop(self):
        wins = self.parse(self.tree())
        self.assertFalse(wb.should_go_home(wins))
        only_min = [x for x in wins if x["hidden"]]
        self.assertTrue(wb.should_go_home(only_min))      # only a minimized app remains
        self.assertTrue(wb.should_go_home([]))

    def test_floating_flag_and_size_button_label(self):
        w = {x["id"]: x for x in self.parse(self.tree())}
        self.assertFalse(w[11]["floating"])
        self.assertTrue(w[14]["floating"])
        self.assertEqual(wb.size_label(w[11]), "❐ Smaller")
        self.assertEqual(wb.size_label(w[14]), "▣ Bigger")
        self.assertEqual(wb.size_label(None), "❐ Smaller")

    def test_label(self):
        w = {"name": "foot", "title": "x" * 40, "hidden": True}
        self.assertEqual(len(wb.label_for(w)), 24)
        self.assertTrue(wb.label_for(w).startswith("– "))


class Api(unittest.TestCase):
    """Drive the real HTTP handler the way xshell-ui does."""

    @classmethod
    def setUpClass(cls):
        reset()
        if os.path.exists(ENV["XSHELL_ACC"]):
            os.remove(ENV["XSHELL_ACC"])
        cls.srv = xd.ThreadingHTTPServer(("127.0.0.1", xd.PORT), xd.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def post(self, path, **body):
        c = http.client.HTTPConnection("127.0.0.1", xd.PORT)
        c.request("POST", path, json.dumps(body), {"X-Token": xd.TOKEN, "Origin": f"http://127.0.0.1:{xd.PORT}", "Content-Type": "application/json"})
        return json.loads(c.getresponse().read())

    def test_shutdown_is_graceful_and_kill_stays_separate(self):
        import inspect
        src = inspect.getsource(xd.shutdown)
        self.assertIn('"poweroff"]', src)
        self.assertNotIn("--force", src)                     # a normal shutdown, not the forced one
        self.assertIn("--force", inspect.getsource(xd.kill))
        self.assertEqual(self.post("/api/shutdown"), {"ok": True})   # XSHELL_DRY is set, so nothing really happens
        self.assertEqual(self.post("/api/kill"), {"ok": True})

    def test_productivity_api(self):
        self.assertEqual(self.post("/api/calc", expr="3*(4+1)"), {"ok": True, "result": "15"})
        self.assertFalse(self.post("/api/calc", expr="__import__('os')")["ok"])
        self.assertTrue(self.post("/api/todos/save", items=[{"text": "Write report", "done": False}])["ok"])
        self.assertEqual(self.post("/api/todos")["items"], [{"text": "Write report", "done": False}])
        self.assertIsInstance(self.post("/api/catalog"), list)
        # never removes anything unless it is a catalog app in Work Mode (here the mode is EDU or empty, and "bash" is not a catalog app)
        self.assertEqual(self.raw("/api/uninstall", pkg="bash"), 400)
        self.assertEqual(self.raw("/api/uninstall", pkg="../../x"), 400)

    def test_deb_api_refuses_paths_outside_the_list(self):
        self.assertEqual(self.raw("/api/deb/info", path="/etc/passwd"), 400)
        self.assertEqual(self.raw("/api/deb/install", path="/etc/passwd"), 400)
        self.assertIsInstance(self.post("/api/deb/list"), list)

    def raw(self, url, **body):
        c = http.client.HTTPConnection("127.0.0.1", xd.PORT)
        c.request("POST", url, json.dumps(body), {"X-Token": xd.TOKEN, "Origin": f"http://127.0.0.1:{xd.PORT}", "Content-Type": "application/json"})
        return c.getresponse().status

    def test_flow(self):
        self.assertTrue(self.post("/api/setup", name="Kid", password="parent-pass", mode="edu")["ok"])
        self.assertFalse(self.post("/api/parent", password="nope", action="get")["ok"])
        r = self.post("/api/parent", password="parent-pass", action="limits", value={"weekday": 20, "weekend": 60})
        self.assertTrue(r["ok"])
        self.assertEqual((r["limit_weekday"], r["limit_weekend"]), (20, 60))
        r = self.post("/api/parent", password="parent-pass", action="hours", value={"enabled": True, "apps": True, "start": "00:00", "end": "00:01"})
        self.assertTrue(r["ok"])
        # bedtime is now (unless the test runs at exactly 00:00): launching must be refused
        if not xd.in_hours(xd.jload(ENV["XSHELL_EDUCFG"], {})):
            self.assertIn("bedtime", self.post("/api/launch", url="https://scratch.mit.edu")["msg"].lower())
            self.assertFalse(self.post("/api/edu")["open"])
        self.assertTrue(self.post("/api/parent", password="parent-pass", action="installs", value=False)["ok"])
        self.assertEqual(self.post("/api/search", q="tux"), [])
        self.assertFalse(self.post("/api/install", pkg="tuxpaint")["ok"])
        for _ in range(5):
            self.post("/api/parent", password="bad", action="get")
        self.assertTrue(self.post("/api/parent", password="parent-pass", action="get")["locked"])

    def test_requires_token(self):
        c = http.client.HTTPConnection("127.0.0.1", xd.PORT)
        c.request("POST", "/api/parent", "{}", {"Origin": f"http://127.0.0.1:{xd.PORT}"})
        self.assertEqual(c.getresponse().status, 403)


if __name__ == "__main__":
    unittest.main()
