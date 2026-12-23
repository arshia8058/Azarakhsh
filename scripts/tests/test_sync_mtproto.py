import os, stat, sys, tempfile, unittest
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


if __name__ == "__main__":
    unittest.main()
