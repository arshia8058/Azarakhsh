import contextlib, io, os, stat, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_mtproto


def conf(adtag="ab" * 16, secret="11" * 16, middle=True):
    tag = f'\n[access.user_ad_tags]\nsponsor_1 = "{adtag}"\n' if adtag else ""
    return (
        f"[general]\nuse_middle_proxy = {str(middle).lower()}\n\n"
        "[server]\nport = 25235\n\n"
        "[censorship]\ntls_domain = \"dl.google.com\"\n\n"
        "[access.users]\n"
        f"default = \"{'00' * 16}\"\n"
        f"sponsor_1 = \"{secret}\"\n" + tag)


class SyncMtprotoTest(unittest.TestCase):
    def test_apply_unchanged_and_mode_600(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            self.assertEqual(
                sync_mtproto.apply_mtproto_config(True, conf(), dest),
                "applied")
            self.assertEqual(oct(os.stat(dest).st_mode & 0o777), "0o600")
            self.assertEqual(
                sync_mtproto.apply_mtproto_config(True, conf(), dest),
                "unchanged")

    def test_disabled_removes_and_stops(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            sync_mtproto.apply_mtproto_config(True, conf(), dest)
            self.assertEqual(
                sync_mtproto.apply_mtproto_config(False, "", dest),
                "disabled")
            self.assertFalse(os.path.exists(dest))

    def test_direct_mode_without_adtag_is_valid(self):
        # No sponsor active: direct-DC fast path must validate and
        # apply (this is the speed fix); no restart-loop either.
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            direct = conf(adtag="", middle=False)
            self.assertEqual(sync_mtproto.validate_mtproto_config(direct), 2)
            self.assertEqual(
                sync_mtproto.apply_mtproto_config(True, direct, dest),
                "applied")
            self.assertEqual(
                sync_mtproto.apply_mtproto_config(True, direct, dest),
                "unchanged")

    def test_validation_refuses_bad_shapes(self):
        for bad in (
            # adtag present but direct mode: channel could never show
            conf(middle=False),
            # mode line missing entirely
            conf().replace("use_middle_proxy = true\n", ""),
            conf(adtag="not-hex"),
            conf(secret="00" * 16),          # duplicate of default
            conf(secret="xyz"),
            "[general]\nuse_middle_proxy = true\n[server]\nport = 1\n",
        ):
            with self.assertRaises(ValueError):
                sync_mtproto.validate_mtproto_config(bad)

    def test_restart_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            sync_mtproto.apply_mtproto_config(True, conf(), dest)
            with self.assertRaises(RuntimeError):
                sync_mtproto.apply_mtproto_config(
                    True, conf(adtag="cd" * 16), dest,
                    restart_cmd="false")
            with open(dest) as f:
                self.assertIn("ab" * 16, f.read())



    def test_empty_restart_and_stop_cmd_warn_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_mtproto.apply_mtproto_config(
                        True, conf(), dest), "applied")
            self.assertIn("WARNING", err.getvalue())
            self.assertIn("VIREON_MTPROTO_RESTART_CMD", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_mtproto.apply_mtproto_config(
                        True, conf(), dest), "unchanged")
            self.assertNotIn("WARNING", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_mtproto.apply_mtproto_config(
                        False, "", dest), "disabled")
            self.assertIn("VIREON_MTPROTO_STOP_CMD", err.getvalue())
            self.assertFalse(os.path.exists(dest))

def direct_conf(secret="22" * 16, port=10005, sni="www.google.com"):
    return (
        "[general]\nuse_middle_proxy = false\nfast_mode = true\n\n"
        f"[server]\nport = {port}\n"
        'listen_addr_ipv4 = "127.0.0.1"\n\n'
        '[server.api]\nenabled = true\nlisten = "127.0.0.1:9092"\n\n'
        f'[censorship]\ntls_domain = "{sni}"\n\n'
        "[access.users]\n"
        f'direct = "{secret}"\n')


class SyncMtprotoSplitTest(unittest.TestCase):
    def test_pair_apply_unchanged_and_removal(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            dd = os.path.join(d, "telemt-direct.toml")
            sponsor = conf().replace(
                "[censorship]", '[server.api]\nlisten = "127.0.0.1:9091"'
                "\n\n[censorship]")
            self.assertEqual(
                sync_mtproto.apply_mtproto_configs(
                    True, sponsor, direct_conf(), dest, dd,
                    restart_cmd="true", direct_restart_cmd="true"),
                ("applied", "applied"))
            self.assertEqual(oct(os.stat(dd).st_mode & 0o777), "0o600")
            self.assertEqual(
                sync_mtproto.apply_mtproto_configs(
                    True, sponsor, direct_conf(), dest, dd,
                    restart_cmd="true", direct_restart_cmd="true"),
                ("unchanged", "unchanged"))
            # Sponsor inactive: direct removed + stopped, sponsor
            # flips to direct-DC single instance.
            self.assertEqual(
                sync_mtproto.apply_mtproto_configs(
                    True, conf(adtag="", middle=False), None, dest, dd,
                    restart_cmd="true", direct_stop_cmd="true"),
                ("applied", "applied"))
            self.assertFalse(os.path.exists(dd))
            # Disabled removes both.
            sync_mtproto.apply_mtproto_configs(
                True, sponsor, direct_conf(), dest, dd,
                restart_cmd="true", direct_restart_cmd="true")
            self.assertEqual(
                sync_mtproto.apply_mtproto_configs(
                    False, "", None, dest, dd,
                    stop_cmd="true", direct_stop_cmd="true"),
                ("disabled", "disabled"))
            self.assertFalse(os.path.exists(dest))
            self.assertFalse(os.path.exists(dd))

    def test_pair_validation_refuses_collisions_and_tags(self):
        sponsor = conf()
        for bad_direct in (
            direct_conf(port=25235),               # listen port clash
            direct_conf(sni="dl.google.com"),      # SNI clash
            direct_conf().replace("use_middle_proxy = false",
                                  "use_middle_proxy = true"),
            direct_conf() + '\n[access.user_ad_tags]\n'
                            f'direct = "{"ab" * 16}"\n',
        ):
            with self.assertRaises(ValueError):
                sync_mtproto.validate_mtproto_pair(sponsor, bad_direct)
        # Direct sibling requires sponsor middle mode.
        with self.assertRaises(ValueError):
            sync_mtproto.validate_mtproto_pair(
                conf(adtag="", middle=False), direct_conf())

    def test_direct_restart_failure_rolls_back_both(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            dd = os.path.join(d, "telemt-direct.toml")
            sync_mtproto.apply_mtproto_configs(
                True, conf(), direct_conf(), dest, dd,
                restart_cmd="true", direct_restart_cmd="true")
            with self.assertRaises(RuntimeError):
                sync_mtproto.apply_mtproto_configs(
                    True, conf(adtag="cd" * 16),
                    direct_conf(secret="33" * 16), dest, dd,
                    restart_cmd="true", direct_restart_cmd="false")
            with open(dest) as f:
                self.assertIn("ab" * 16, f.read())
            with open(dd) as f:
                self.assertIn("22" * 16, f.read())

    def test_direct_cmd_fallback_and_warning(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "telemt.toml")
            dd = os.path.join(d, "telemt-direct.toml")
            # Fallback: sponsor restart cmd covers direct too.
            marker = os.path.join(d, "ran")
            self.assertEqual(
                sync_mtproto.apply_mtproto_configs(
                    True, conf(), direct_conf(), dest, dd,
                    restart_cmd=f"touch {marker}"),
                ("applied", "applied"))
            self.assertTrue(os.path.exists(marker))
            # No commands at all: loud warning naming the direct env.
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                sync_mtproto.apply_mtproto_configs(
                    True, conf(), direct_conf(secret="33" * 16),
                    dest, dd)
            self.assertIn("VIREON_MTPROTO_DIRECT_RESTART_CMD",
                          err.getvalue())


if __name__ == "__main__":
    unittest.main()
