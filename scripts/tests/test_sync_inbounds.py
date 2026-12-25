import contextlib, io, json, os, stat, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sync_inbounds as s

PANEL = {"inbounds": [
    {"type": "vless", "tag": "vless-in", "listen_port": 11001,
     "users": [{"name": "a", "uuid": "11111111-2222-3333-4444-555555555555"}]},
    {"type": "vmess", "tag": "vmess-in", "listen_port": 11002,
     "users": [{"name": "a", "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0}]},
], "endpoints": [
    {"type": "wireguard", "tag": "wireguard-in", "listen_port": 25235,
     "address": ["10.66.0.1/16"], "private_key": "cHJpdmF0ZQ==",
     "peers": [{"public_key": "cGVlcg==", "allowed_ips": ["10.66.0.8/32"]}]},
], "outbounds": [{"type": "direct", "tag": "direct"}],
 "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"},
                  "v2ray_api": {"listen": "127.0.0.1:10085"}}}
EXISTING = {"inbounds": [
    {"type": "vless", "tag": "vless-in", "listen_port": 11001,
     "users": [{"name": "a", "uuid": "enc:v1:STALE-CIPHERTEXT"}]},
    {"type": "wireguard", "tag": "wireguard-in", "listen_port": 25235,
     "peers": [{"public_key": "c3RhbGU=", "allowed_ips": ["10.66.0.9/32"]}]},
    {"type": "shadowsocks", "tag": "ss-tcp", "listen_port": 25235},
    {"type": "trojan", "tag": "deleted-in-panel", "listen_port": 11009},
], "endpoints": [
    {"type": "wireguard", "tag": "wg-host", "listen_port": 25235,
     "peers": [{"public_key": "c3RhbGU=", "allowed_ips": ["10.66.0.9/32"]}]},
    {"type": "tailscale", "tag": "ts-out"},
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

    def test_merge_panel_wg_replaces_stale_host_wg(self):
        m = s.merge_config(PANEL, EXISTING)
        tags = [ib["tag"] for ib in m["inbounds"]]
        # Host-only inbounds are NOT preserved by default: deleted in
        # panel = deleted on host; legacy WG inbound never survives.
        self.assertEqual(tags, ["vless-in", "vmess-in"])
        self.assertNotIn("enc:", json.dumps(m))
        # Panel WG endpoint replaces the stale host endpoint; the
        # non-WG host endpoint survives.
        eps = m["endpoints"]
        self.assertEqual([e["tag"] for e in eps], ["wireguard-in", "ts-out"])
        self.assertEqual(eps[0]["peers"][0]["allowed_ips"], ["10.66.0.8/32"])
        self.assertNotIn("c3RhbGU=", json.dumps(m))  # stale peer gone
        # host clash secret survives, panel v2ray_api fills the gap
        self.assertEqual(m["experimental"]["clash_api"]["secret"], "host-secret")
        self.assertIn("v2ray_api", m["experimental"])

    def test_merge_host_allowlist_preserves_named_inbounds(self):
        m = s.merge_config(PANEL, EXISTING,
                           s.parse_allowlist("ss-tcp, deleted-in-panel"))
        tags = [ib["tag"] for ib in m["inbounds"]]
        self.assertEqual(tags, ["vless-in", "vmess-in", "ss-tcp",
                                "deleted-in-panel"])
        # Even allowlisted, a host WireGuard inbound is dropped.
        m = s.merge_config(PANEL, EXISTING, s.parse_allowlist("wireguard-in"))
        self.assertNotIn("wireguard",
                         [ib["type"] for ib in m["inbounds"]])

    def test_merge_wg_disabled_removes_host_endpoint(self):
        panel = json.loads(json.dumps(PANEL))
        panel["endpoints"] = []
        m = s.merge_config(panel, EXISTING)
        self.assertEqual([e["tag"] for e in m["endpoints"]], ["ts-out"])
        existing = {"inbounds": [], "endpoints": [
            {"type": "wireguard", "tag": "wg-host", "peers": []}]}
        m = s.merge_config(panel, existing)
        self.assertNotIn("endpoints", m)

    def test_vmess_alter_id_shape(self):
        vm = [ib for ib in s.merge_config(PANEL, {})["inbounds"]
              if ib["type"] == "vmess"][0]
        self.assertEqual(vm["users"][0]["alterId"], 0)  # sing-box spelling
        self.assertNotIn("alter_id", vm["users"][0])    # rejected by sing-box

    def test_install_check_gate_mandatory_with_binary(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            with open(path, "w") as f:
                json.dump({"inbounds": []}, f)
            # Fake sing-box binary that fails `check`.
            fake = os.path.join(d, "sing-box")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\necho bad config >&2\nexit 1\n")
            os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
            merged = s.merge_config(PANEL, {})
            with self.assertRaises(RuntimeError):
                s.install_config(merged, path, singbox_bin=fake)
            with open(path) as f:  # live config untouched
                self.assertEqual(json.load(f), {"inbounds": []})
            # Passing binary: installs; unchanged second time.
            with open(fake, "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
            self.assertEqual(
                s.install_config(merged, path, singbox_bin=fake), "applied")
            self.assertEqual(
                s.install_config(merged, path, singbox_bin=fake), "unchanged")
            # Explicitly configured but missing binary is an error.
            with self.assertRaises(ValueError):
                s.find_singbox_bin(os.path.join(d, "nope"))

    def test_install_restart_rollback_restarts_old(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            counter = os.path.join(d, "count")
            # Restart fails the first time, succeeds after (rollback).
            script = os.path.join(d, "restart.sh")
            with open(script, "w") as f:
                f.write("#!/bin/sh\n"
                        f"n=$(cat {counter} 2>/dev/null || echo 0)\n"
                        f"echo $((n+1)) > {counter}\n"
                        "[ \"$n\" -ge 1 ]\n")
            os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
            merged = s.merge_config(PANEL, {})
            self.assertEqual(s.install_config(merged, path), "applied")
            newer = json.loads(json.dumps(merged))
            newer["inbounds"][0]["listen_port"] = 11099
            with self.assertRaises(RuntimeError):
                s.install_config(newer, path, restart_cmd=script)
            with open(path) as f:  # rolled back
                self.assertEqual(json.load(f)["inbounds"][0]["listen_port"],
                                 11001)
            with open(counter) as f:  # restart ran twice (fail+rollback)
                self.assertEqual(f.read().strip(), "2")

    def test_file_lock(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            with s.file_lock(path):
                self.assertTrue(os.path.exists(path + ".lock"))


    def test_prune_backups_keeps_newest_10(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            with open(path, "w") as f:
                f.write("{}")
            names = []
            for i in range(15):
                name = f"singbox.json.bak-{i:02d}"
                names.append(name)
                p = os.path.join(d, name)
                with open(p, "w") as f:
                    f.write("{}")
                os.utime(p, (1000 + i, 1000 + i))
            # Other backup shapes count too; unrelated files, the
            # lock and symlinks never do.
            for name in ("singbox.json.backup", "other.json.bak",
                         "singbox.json.lock", "notes.txt"):
                p = os.path.join(d, name)
                with open(p, "w") as f:
                    f.write("x")
                os.utime(p, (500, 500))
            os.symlink(path, os.path.join(d, "singbox.json.bak-link"))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                removed = s.prune_config_backups(path, keep=10)
            # 16 backups (15 .bak-NN + .backup), keep newest 10.
            self.assertEqual(removed, 6)
            left = sorted(n for n in os.listdir(d)
                          if n.startswith("singbox.json.bak-"))
            self.assertEqual(left, names[-10:] + ["singbox.json.bak-link"])
            for name in ("singbox.json", "singbox.json.lock",
                         "other.json.bak", "notes.txt"):
                self.assertTrue(os.path.exists(os.path.join(d, name)),
                                name)
            self.assertIn("pruned 6", err.getvalue())
            # Second run: nothing left to prune.
            self.assertEqual(s.prune_config_backups(path, keep=10), 0)

    def test_changed_without_restart_cmd_warns_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            merged = s.merge_config(PANEL, {})
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(s.install_config(merged, path),
                                 "applied")
            self.assertIn("WARNING", err.getvalue())
            self.assertIn("VIREON_SINGBOX_RESTART_CMD", err.getvalue())
            self.assertIn("NOT live", err.getvalue())
            # Unchanged: no warning. Changed with a command: none.
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(s.install_config(merged, path),
                                 "unchanged")
            self.assertNotIn("WARNING", err.getvalue())
            newer = json.loads(json.dumps(merged))
            newer["inbounds"][0]["listen_port"] = 11099
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    s.install_config(newer, path, restart_cmd="true"),
                    "applied")
            self.assertNotIn("WARNING", err.getvalue())

    def test_v2ray_api_capability_autodetect_strips_and_retries(self):
        # Fake sing-box without with_v2ray_api: check fails while
        # v2ray_api present, passes after. No env flag needed.
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "sing-box")
            with open(fake, "w") as fh:
                fh.write("#!/bin/sh\n"
                         "grep -q v2ray_api \"$3\" && "
                         "{ echo 'v2ray api is not included in this "
                         "build' >&2; exit 1; }\n"
                         "exit 0\n")
            os.chmod(fake, 0o755)
            path = os.path.join(d, "singbox.json")
            merged = s.merge_config(PANEL, {})
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    s.install_config(merged, path, singbox_bin=fake,
                                     restart_cmd="true"),
                    "applied")
            self.assertIn("with_v2ray_api", err.getvalue())
            with open(path) as fh:
                installed = json.load(fh)
            self.assertNotIn("v2ray_api", installed["experimental"])
            self.assertIn("clash_api", installed["experimental"])

    def test_run_cmd_timeout(self):
        old = s.CMD_TIMEOUT
        s.CMD_TIMEOUT = 0.2
        try:
            with self.assertRaises(RuntimeError) as cm:
                s.run_cmd("sleep 2")
            self.assertIn("timed out", str(cm.exception))
        finally:
            s.CMD_TIMEOUT = old

if __name__ == "__main__":
    unittest.main()
