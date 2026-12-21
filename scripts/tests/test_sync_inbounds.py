import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_inbounds as s

PANEL = {"inbounds": [
    {"type": "vless", "tag": "vless-in", "listen_port": 11001,
     "users": [{"name": "a", "uuid": "11111111-2222-3333-4444-555555555555"}]},
    {"type": "vmess", "tag": "vmess-in", "listen_port": 11002,
     "users": [{"name": "a", "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0}]},
], "outbounds": [{"type": "direct", "tag": "direct"}],
 "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"},
                  "v2ray_api": {"listen": "127.0.0.1:10085"}}}
EXISTING = {"inbounds": [
    {"type": "vless", "tag": "vless-in", "listen_port": 11001,
     "users": [{"name": "a", "uuid": "enc:v1:STALE-CIPHERTEXT"}]},
    {"type": "wireguard", "tag": "wireguard-in", "listen_port": 25235},
    {"type": "shadowsocks", "tag": "ss-tcp", "listen_port": 25235},
], "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090",
                                  "secret": "host-secret"}}}

class SyncTest(unittest.TestCase):
    def test_enc_credentials_rejected(self):
        bad = json.loads(json.dumps(PANEL))
        bad["inbounds"][0]["users"][0]["uuid"] = "enc:v1:abc123"
        with self.assertRaises(ValueError):
            s.merge_config(bad, {})
        with self.assertRaises(ValueError):
            s.assert_no_ciphertext({"x": "enc:whatever"})

    def test_merge_replaces_panel_tags_keeps_host_only(self):
        m = s.merge_config(PANEL, EXISTING)
        tags = [ib["tag"] for ib in m["inbounds"]]
        self.assertEqual(tags, ["vless-in", "vmess-in", "wireguard-in", "ss-tcp"])
        self.assertNotIn("enc:", json.dumps(m))
        # host clash secret survives, panel v2ray_api fills the gap
        self.assertEqual(m["experimental"]["clash_api"]["secret"], "host-secret")
        self.assertIn("v2ray_api", m["experimental"])

    def test_vmess_alter_id_shape(self):
        vm = [ib for ib in s.merge_config(PANEL, {})["inbounds"]
              if ib["type"] == "vmess"][0]
        self.assertEqual(vm["users"][0]["alterId"], 0)  # sing-box spelling
        self.assertNotIn("alter_id", vm["users"][0])    # rejected by sing-box

if __name__ == "__main__":
    unittest.main()
