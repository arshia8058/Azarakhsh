import contextlib, io, os, stat, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_awg

CONF = "[Interface]\nPrivateKey = x\nListenPort = 25410\n"


def _script(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


class SyncAwgTest(unittest.TestCase):
    def test_main_passes_panel_url_to_make_opener(self):
        # Regression (2026-12-21 sandbox crash): make_opener(panel_url)
        # requires the argument; sync_awg called it with none.
        with tempfile.TemporaryDirectory() as d:
            env = {"VIREON_PANEL_URL": "http://127.0.0.1:18099",
                   "VIREON_AWG_CONFIG": os.path.join(d, "awg0.conf"),
                   "VIREON_AWG_RESTART_CMD": "",
                   "VIREON_AWG_STOP_CMD": ""}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(sync_awg, "make_opener",
                                      return_value=object()) as make_opener, \
                    mock.patch.object(sync_awg, "fetch_awg_config",
                                      return_value="") as fetch:
                self.assertEqual(sync_awg.main(), 0)
        make_opener.assert_called_once_with("http://127.0.0.1:18099")
        fetch.assert_called_once_with("http://127.0.0.1:18099",
                                      make_opener.return_value)

    def test_disable_removes_file_and_stops(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "awg0.conf")
            marker = os.path.join(d, "stopped")
            stop = _script(d, "stop.sh", f"touch {marker}\n")
            self.assertEqual(
                sync_awg.apply_awg_config(CONF, dest), "applied")
            self.assertEqual(oct(os.stat(dest).st_mode & 0o777), "0o600")
            self.assertEqual(
                sync_awg.apply_awg_config("", dest, stop_cmd=stop),
                "disabled")
            self.assertFalse(os.path.exists(dest))
            self.assertTrue(os.path.exists(marker))
            # Already disabled: no-op, stop not run again.
            os.unlink(marker)
            self.assertEqual(
                sync_awg.apply_awg_config("", dest, stop_cmd=stop),
                "disabled")
            self.assertFalse(os.path.exists(marker))

    def test_restart_failure_rolls_back_and_restarts(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "awg0.conf")
            counter = os.path.join(d, "count")
            restart = _script(
                d, "restart.sh",
                f"n=$(cat {counter} 2>/dev/null || echo 0)\n"
                f"echo $((n+1)) > {counter}\n"
                "[ \"$n\" -ge 1 ]\n")  # fail first, succeed on rollback
            self.assertEqual(
                sync_awg.apply_awg_config(CONF, dest), "applied")
            newer = CONF.replace("25410", "25411")
            with self.assertRaises(RuntimeError):
                sync_awg.apply_awg_config(newer, dest,
                                          restart_cmd=restart)
            with open(dest) as f:  # old conf restored
                self.assertEqual(f.read(), CONF)
            with open(counter) as f:  # restarted twice
                self.assertEqual(f.read().strip(), "2")
            # Unchanged conf: no restart.
            self.assertEqual(
                sync_awg.apply_awg_config(CONF, dest,
                                          restart_cmd=restart),
                "unchanged")

    def test_malformed_conf_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "awg0.conf")
            with self.assertRaises(ValueError):
                sync_awg.apply_awg_config("garbage", dest)
            self.assertFalse(os.path.exists(dest))



    def test_empty_restart_and_stop_cmd_warn_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "awg0.conf")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_awg.apply_awg_config(CONF, dest), "applied")
            self.assertIn("WARNING", err.getvalue())
            self.assertIn("VIREON_AWG_RESTART_CMD", err.getvalue())
            # Unchanged: silent.
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_awg.apply_awg_config(CONF, dest), "unchanged")
            self.assertNotIn("WARNING", err.getvalue())
            # Disabled removal with no stop/restart cmd: warns,
            # still removes and reports disabled (exit stays 0).
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_awg.apply_awg_config("", dest), "disabled")
            self.assertIn("VIREON_AWG_STOP_CMD", err.getvalue())
            self.assertFalse(os.path.exists(dest))

if __name__ == "__main__":
    unittest.main()
