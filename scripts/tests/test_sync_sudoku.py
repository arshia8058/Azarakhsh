import contextlib, io, json, os, stat, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_sudoku
from sync_inbounds import disable_pending_path


def conf(users=("0123456789abcdef",), port=8447):
    return json.dumps({
        "mode": "server", "transport": "tcp", "local_port": port,
        "fallback_address": "127.0.0.1:80", "key": "a" * 64,
        "aead": "chacha20-poly1305", "suspicious_action": "fallback",
        "padding_min": 5, "padding_max": 15, "ascii": "prefer_entropy",
        "enable_pure_downlink": True, "multiplex": "off",
        "httpmask": {"disable": False, "mode": "legacy", "tls": False,
                     "host": "", "path_root": ""},
        "users": [{"alias": f"u{i}", "key": k} for i, k in enumerate(users)],
        "external_controller": "127.0.0.1:19090", "secret": "ctl",
    }, indent=2) + "\n"


def _script(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


class SyncSudokuTest(unittest.TestCase):
    def test_apply_unchanged_and_mode_600(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku.json")
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(True, conf(), dest),
                "applied")
            self.assertEqual(oct(os.stat(dest).st_mode & 0o777), "0o600")
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(True, conf(), dest),
                "unchanged")

    def test_disabled_and_empty_whitelist_remove_and_stop(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku.json")
            marker = os.path.join(d, "stopped")
            stop = _script(d, "stop.sh", f"touch {marker}\n")
            sync_sudoku.apply_sudoku_config(True, conf(), dest)
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(False, conf(), dest,
                                                stop_cmd=stop),
                "disabled")
            self.assertFalse(os.path.exists(dest))
            self.assertTrue(os.path.exists(marker))
            # Empty whitelist: never risk an open server.
            sync_sudoku.apply_sudoku_config(True, conf(), dest)
            os.unlink(marker)
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(True, conf(users=()), dest,
                                                stop_cmd=stop),
                "disabled")
            self.assertFalse(os.path.exists(dest))
            self.assertTrue(os.path.exists(marker))
            # Already disabled: no-op.
            os.unlink(marker)
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(False, conf(), dest,
                                                stop_cmd=stop),
                "disabled")
            self.assertFalse(os.path.exists(marker))

    def test_restart_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku.json")
            counter = os.path.join(d, "count")
            restart = _script(
                d, "restart.sh",
                f"n=$(cat {counter} 2>/dev/null || echo 0)\n"
                f"echo $((n+1)) > {counter}\n"
                "[ \"$n\" -ge 1 ]\n")
            sync_sudoku.apply_sudoku_config(True, conf(), dest)
            with self.assertRaises(RuntimeError):
                sync_sudoku.apply_sudoku_config(
                    True, conf(port=8448), dest, restart_cmd=restart)
            with open(dest) as f:
                self.assertEqual(f.read(), conf())
            with open(counter) as f:
                self.assertEqual(f.read().strip(), "2")

    def test_malformed_and_private_key_whitelist_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku.json")
            for bad in ("garbage", conf(users=("b" * 128,)),
                        conf(users=("0123456789abcdef",
                                    "0123456789abcdef"))):
                with self.assertRaises(ValueError):
                    sync_sudoku.apply_sudoku_config(True, bad, dest)
                self.assertFalse(os.path.exists(dest))

    def test_fetch_rejects_enc_ciphertext(self):
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self):
                return json.dumps({
                    "sudoku_enabled": True,
                    "sudoku_config_json": '{"secret":"enc:v1:xyz"}',
                }).encode()
        class Opener:
            def open(self, url, timeout=30):
                assert url.endswith("/api/protocols/sudoku/server-config")
                return Resp()
        with self.assertRaises(ValueError):
            sync_sudoku.fetch_sudoku_config("http://127.0.0.1:18080",
                                            Opener())

    def test_main_passes_panel_url_to_make_opener(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"VIREON_PANEL_URL": "http://127.0.0.1:18099",
                   "VIREON_SUDOKU_CONFIG": os.path.join(d, "sudoku.json"),
                   "VIREON_SUDOKU_RESTART_CMD": "",
                   "VIREON_SUDOKU_STOP_CMD": ""}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(sync_sudoku, "make_opener",
                                      return_value=object()) as make_opener, \
                    mock.patch.object(sync_sudoku, "fetch_sudoku_config",
                                      return_value=(False, conf())) as fetch:
                self.assertEqual(sync_sudoku.main(), 0)
        make_opener.assert_called_once_with("http://127.0.0.1:18099")
        fetch.assert_called_once_with("http://127.0.0.1:18099",
                                      make_opener.return_value)



    def test_empty_restart_and_stop_cmd_warn_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku-server.json")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_sudoku.apply_sudoku_config(
                        True, conf(), dest), "applied")
            self.assertIn("WARNING", err.getvalue())
            self.assertIn("VIREON_SUDOKU_RESTART_CMD", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_sudoku.apply_sudoku_config(
                        True, conf(), dest), "unchanged")
            self.assertNotIn("WARNING", err.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    sync_sudoku.apply_sudoku_config(
                        False, conf(), dest), "disabled")
            self.assertIn("VIREON_SUDOKU_STOP_CMD", err.getvalue())
            self.assertFalse(os.path.exists(dest))


    def test_disabled_malformed_config_still_disables(self):
        # Disable before validation: a malformed body with
        # enabled=False (or an empty whitelist with other fields
        # broken) must still remove + stop, never raise and leave
        # the stale whitelist serving.
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku.json")
            marker = os.path.join(d, "stopped")
            stop = _script(d, "stop.sh", f"touch {marker}\n")
            for enabled, body in ((False, "garbage{{{"),
                                  (False, '{"secret":"enc:v1:x"}'),
                                  (True, '{"users": []}'),
                                  (True, "")):
                sync_sudoku.apply_sudoku_config(True, conf(), dest)
                if os.path.exists(marker):
                    os.unlink(marker)
                self.assertEqual(
                    sync_sudoku.apply_sudoku_config(
                        enabled, body, dest, stop_cmd=stop),
                    "disabled", (enabled, body))
                self.assertFalse(os.path.exists(dest))
                self.assertTrue(os.path.exists(marker))

    def test_disable_retryable_and_mode_repair(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "sudoku.json")
            counter = os.path.join(d, "count")
            stop = _script(
                d, "stop.sh",
                f"n=$(cat {counter} 2>/dev/null || echo 0)\n"
                f"echo $((n+1)) > {counter}\n"
                "[ \"$n\" -ge 1 ]\n")
            sync_sudoku.apply_sudoku_config(True, conf(), dest)
            os.chmod(dest, 0o644)
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(True, conf(), dest),
                "unchanged")
            self.assertEqual(oct(os.stat(dest).st_mode & 0o777), "0o600")
            with self.assertRaises(RuntimeError):
                sync_sudoku.apply_sudoku_config(
                    False, conf(), dest, stop_cmd=stop)
            self.assertTrue(os.path.exists(disable_pending_path(dest)))
            self.assertEqual(
                sync_sudoku.apply_sudoku_config(
                    False, conf(), dest, stop_cmd=stop),
                "disabled")
            self.assertFalse(os.path.exists(disable_pending_path(dest)))
            with open(counter) as f:
                self.assertEqual(f.read().strip(), "2")

if __name__ == "__main__":
    unittest.main()
