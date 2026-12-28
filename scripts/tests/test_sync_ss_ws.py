import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_ss_ws  # noqa: E402


def bridge(port=11005, upstream=27976, host="sang.example.com",
           path="/api/v1/abc123"):
    return {"tag": "shadowsocks-ws", "protocol": "shadowsocks",
            "transport": "ws", "kind": "v2ray-plugin",
            "listen": f"127.0.0.1:{port}",
            "upstream": f"127.0.0.1:{upstream}",
            "host": host, "path": path}


class NormalizeBridges(unittest.TestCase):
    def test_panel_bridge_shape(self):
        out = sync_ss_ws.normalize_bridges([bridge()])
        self.assertEqual(out, [{"tag": "shadowsocks-ws",
                                "listen_port": 11005,
                                "upstream_port": 27976,
                                "host": "sang.example.com",
                                "path": "/api/v1/abc123"}])

    def test_missing_upstream_rejected(self):
        # No direct SS inbound => panel emits upstream null; running
        # a bridge to nowhere must fail loudly, not silently.
        b = bridge()
        b["upstream"] = None
        with self.assertRaises(ValueError):
            sync_ss_ws.normalize_bridges([b])

    def test_duplicate_listen_rejected(self):
        with self.assertRaises(ValueError):
            sync_ss_ws.normalize_bridges([bridge(), bridge()])

    def test_non_loopback_rejected(self):
        b = bridge()
        b["listen"] = "0.0.0.0:11005"
        with self.assertRaises(ValueError):
            sync_ss_ws.normalize_bridges([b])

    def test_empty_and_none(self):
        self.assertEqual(sync_ss_ws.normalize_bridges(None), [])
        self.assertEqual(sync_ss_ws.normalize_bridges([]), [])


class ApplyBridges(unittest.TestCase):
    def test_write_then_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "bridges.json")
            bridges = sync_ss_ws.normalize_bridges([bridge()])
            self.assertEqual(
                sync_ss_ws.apply_bridges(bridges, dest, "true"),
                "applied")
            with open(dest) as f:
                self.assertEqual(json.load(f), bridges)
            self.assertEqual(
                sync_ss_ws.apply_bridges(bridges, dest, "false"),
                "unchanged")  # restart cmd not run when unchanged


class PluginArgv(unittest.TestCase):
    def test_mux0_server_mode(self):
        argv = sync_ss_ws.plugin_argv(
            sync_ss_ws.normalize_bridges([bridge()])[0],
            "cores/v2ray-plugin")
        self.assertEqual(argv[:5], ["cores/v2ray-plugin", "-server",
                                    "-mode", "websocket", "-mux"])
        self.assertIn("0", argv)
        self.assertIn("11005", argv)
        self.assertIn("27976", argv)


if __name__ == "__main__":
    unittest.main()

class RollbackTest(unittest.TestCase):
    def test_restart_failure_rolls_back(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            dest=os.path.join(d,"b.json"); open(dest,"w").write("[]\n")
            bridges=[{"tag":"x","listen_port":11005,"upstream_port":27976,"host":"h.example.org","path":"/p"}]
            with self.assertRaises(RuntimeError):
                sync_ss_ws.apply_bridges(bridges,dest,"false")
            self.assertEqual(open(dest).read(),"[]\n")
    def test_upstream_loop_rejected(self):
        with self.assertRaises(ValueError):
            sync_ss_ws.normalize_bridges([{"kind":"v2ray-plugin","listen":"127.0.0.1:11005","upstream":"127.0.0.1:11005","host":"h","path":"/p"}])
