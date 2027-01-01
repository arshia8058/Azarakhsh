import io, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_xray as x

XHTTP = {"log": {"loglevel": "warning"}, "inbounds": [
    {"tag": "vless-xhttp", "listen": "127.0.0.1", "port": 11006,
     "protocol": "vless",
     "settings": {"clients": [{"id": "11111111-2222-3333-4444-555555555555",
                               "email": "a"}], "decryption": "none"},
     "streamSettings": {"network": "xhttp", "security": "none",
                        "xhttpSettings": {"path": "/vireon-vless-xh9",
                                          "host": "panel.example.com",
                                          "mode": "auto"}}}],
    "outbounds": [{"tag": "direct", "protocol": "freedom"}]}


class FakeOpener:
    def __init__(self, payload):
        self.payload = payload

    def open(self, url, timeout=30):
        assert url.endswith("/api/inbounds/config?engine=xray"), url
        return io.BytesIO(json.dumps(self.payload).encode())


class SyncXrayTest(unittest.TestCase):
    def test_fetch_accepts_xhttp_only(self):
        cfg = x.fetch_xray_config("http://127.0.0.1:18080",
                                  FakeOpener({"config": XHTTP}))
        self.assertEqual(cfg["inbounds"][0]["tag"], "vless-xhttp")

    def test_front_xhttp_normalised_packet_up_empty_host(self):
        # Behind-nginx shape (loopback, security none) with the
        # panel-generated front host + auto mode: sync must force
        # packet-up + empty host (sandbox-proven 2026-12-22; the
        # front Host mismatch made xray answer 404). Path kept.
        cfg = x.fetch_xray_config("http://127.0.0.1:18080",
                                  FakeOpener({"config": XHTTP}))
        settings = cfg["inbounds"][0]["streamSettings"]["xhttpSettings"]
        self.assertEqual(settings["mode"], "packet-up")
        self.assertEqual(settings["host"], "")
        self.assertEqual(settings["path"], "/vireon-vless-xh9")
        # Idempotent: a second sync of the normalised config is a
        # no-op, so install_config reports "unchanged".
        again = x.fetch_xray_config("http://127.0.0.1:18080",
                                    FakeOpener({"config": cfg}))
        self.assertEqual(again, cfg)

    def test_direct_xhttp_left_untouched(self):
        # Direct allocated-port inbounds (tls/reality, non-loopback)
        # keep generated mode/host: Reality auto clients pick
        # stream-one and must not be forced to packet-up.
        for listen, security in [("0.0.0.0", "reality"),
                                 ("0.0.0.0", "tls"),
                                 ("127.0.0.1", "reality")]:
            cfg = json.loads(json.dumps(XHTTP))
            ib = cfg["inbounds"][0]
            ib["listen"] = listen
            ib["streamSettings"]["security"] = security
            out = x.fetch_xray_config("http://x",
                                      FakeOpener({"config": cfg}))
            settings = out["inbounds"][0]["streamSettings"]["xhttpSettings"]
            self.assertEqual(settings["mode"], "auto", (listen, security))
            self.assertEqual(settings["host"], "panel.example.com",
                             (listen, security))

    def test_front_xhttp_missing_settings_created(self):
        cfg = json.loads(json.dumps(XHTTP))
        del cfg["inbounds"][0]["streamSettings"]["xhttpSettings"]
        out = x.fetch_xray_config("http://x", FakeOpener({"config": cfg}))
        settings = out["inbounds"][0]["streamSettings"]["xhttpSettings"]
        self.assertEqual(settings, {"mode": "packet-up", "host": ""})

    def test_fetch_accepts_reality_tcp(self):
        cfg=json.loads(json.dumps(XHTTP)); ib=cfg["inbounds"][0]
        ib["streamSettings"]={"network":"tcp","security":"reality","realitySettings":{"dest":"www.microsoft.com:443"}}
        out=x.fetch_xray_config("http://x",FakeOpener({"config":cfg}))
        self.assertEqual(out["inbounds"][0]["streamSettings"]["security"],"reality")
    def test_fetch_rejects_non_xhttp_and_ciphertext(self):
        bad = json.loads(json.dumps(XHTTP))
        bad["inbounds"][0]["streamSettings"]["network"] = "ws"
        with self.assertRaises(ValueError):
            x.fetch_xray_config("http://x", FakeOpener({"config": bad}))
        bad = json.loads(json.dumps(XHTTP))
        bad["inbounds"][0]["settings"]["clients"][0]["id"] = "enc:v1:abc"
        with self.assertRaises(ValueError):
            x.fetch_xray_config("http://x", FakeOpener({"config": bad}))

    def test_install_unchanged_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "xray.json")
            self.assertEqual(x.install_config(XHTTP, path), "applied")
            self.assertEqual(x.install_config(XHTTP, path), "unchanged")
            newer = json.loads(json.dumps(XHTTP))
            newer["inbounds"][0]["port"] = 11007
            with self.assertRaises(RuntimeError):
                x.install_config(newer, path, restart_cmd="false")
            # rolled back to the previous config
            self.assertEqual(json.load(open(path))["inbounds"][0]["port"],
                             11006)

    def test_missing_binary_is_honest_error(self):
        # xhttp inbounds + no xray binary -> exit 2, config untouched.
        orig_fetch = x.fetch_xray_config
        orig_find = x.find_xray_bin
        x.fetch_xray_config = lambda url, opener: XHTTP
        x.find_xray_bin = lambda explicit="": ""
        os.environ["VIREON_SESSION_COOKIE"] = "test"
        try:
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "xray.json")
                rc = x.main(["--config", path])
                self.assertEqual(rc, 2)
                self.assertFalse(os.path.exists(path))
                # No xhttp inbounds -> idle config succeeds w/o binary.
                x.fetch_xray_config = lambda url, opener: {
                    "inbounds": [], "outbounds": []}
                self.assertEqual(x.main(["--config", path]), 0)
                self.assertEqual(json.load(open(path))["inbounds"], [])
        finally:
            x.fetch_xray_config = orig_fetch
            x.find_xray_bin = orig_find
            del os.environ["VIREON_SESSION_COOKIE"]



    def test_install_mode_600_and_repair(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "xray.json")
            self.assertEqual(x.install_config(XHTTP, path), "applied")
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            os.chmod(path, 0o644)
            self.assertEqual(x.install_config(XHTTP, path), "unchanged")
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")

    def test_fetch_and_install_shape_rejected(self):
        for bad in ({"inbounds": "nope"}, {"inbounds": ["nope"]},
                    {"inbounds": [{"tag": "t",
                                   "streamSettings": "nope"}]}):
            with self.assertRaises(ValueError):
                x.fetch_xray_config("http://x",
                                    FakeOpener({"config": bad}))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "xray.json")
            with self.assertRaises(ValueError):
                x.install_config({"inbounds": "nope"}, path)
            self.assertFalse(os.path.exists(path))

    def test_main_holds_flock_during_fetch_install(self):
        seen = {}
        orig_fetch = x.fetch_xray_config

        def fetch(url, opener):
            seen["lock_exists"] = os.path.exists(
                seen["path"] + ".lock")
            return {"inbounds": [], "outbounds": []}

        x.fetch_xray_config = fetch
        os.environ["VIREON_SESSION_COOKIE"] = "test"
        try:
            with tempfile.TemporaryDirectory() as d:
                seen["path"] = os.path.join(d, "xray.json")
                self.assertEqual(x.main(["--config", seen["path"]]), 0)
        finally:
            x.fetch_xray_config = orig_fetch
            del os.environ["VIREON_SESSION_COOKIE"]
        self.assertTrue(seen["lock_exists"])

if __name__ == "__main__":
    unittest.main()
