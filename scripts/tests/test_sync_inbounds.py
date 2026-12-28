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

class _FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode()
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
    def read(self, *args):
        return self._body

class _FakeOpener:
    def __init__(self, payload):
        self.payload = payload
        self.urls = []
    def open(self, url, timeout=None):
        self.urls.append(url)
        return _FakeResponse(self.payload)

class SyncTest(unittest.TestCase):
    def test_fetch_panel_payload_returns_config_and_hy2_meta(self):
        # Regression: _main_locked unpacked fetch_panel_payload()
        # before the function existed -> NameError on every sync,
        # sing-box never started, configs showed no ping.
        meta = {"enabled": True, "sni": "cdn.example.com",
                "cert_path": "/tmp/hy2-cert.pem",
                "key_path": "/tmp/hy2-key.pem",
                "pinned_ca256": "ab" * 32}
        opener = _FakeOpener({"engine": "singbox", "config": PANEL,
                              "hysteria2": meta})
        cfg, hy2_meta = s.fetch_panel_payload(
            "http://127.0.0.1:18080/", opener)
        self.assertEqual(cfg, PANEL)
        self.assertEqual(hy2_meta, meta)
        self.assertEqual(
            opener.urls,
            ["http://127.0.0.1:18080/api/inbounds/config?engine=singbox"])
        # Compat: config-only helper still returns just the config.
        self.assertEqual(
            s.fetch_panel_config("http://127.0.0.1:18080",
                                 _FakeOpener({"config": PANEL,
                                              "hysteria2": meta})),
            PANEL)
        # Hy2 disabled: panel sends null -> empty metadata, no crash.
        cfg, hy2_meta = s.fetch_panel_payload(
            "http://127.0.0.1:18080",
            _FakeOpener({"config": PANEL, "hysteria2": None}))
        self.assertEqual(cfg, PANEL)
        self.assertEqual(hy2_meta, {})
        # Bare config object (no wrapper) still accepted.
        cfg, hy2_meta = s.fetch_panel_payload(
            "http://127.0.0.1:18080", _FakeOpener(PANEL))
        self.assertEqual(cfg, PANEL)
        self.assertEqual(hy2_meta, {})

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
            # Next poll re-merges from the panel (v2ray_api present
            # again): must be "unchanged", not re-apply + restart
            # every poll. restart_cmd=false proves no restart ran.
            merged2 = s.merge_config(PANEL, {})
            self.assertIn("v2ray_api", merged2["experimental"])
            self.assertEqual(
                s.install_config(merged2, path, singbox_bin=fake,
                                 restart_cmd="false"),
                "unchanged")

    def test_probe_core_version(self):
        self.assertEqual(s.probe_core_version(""), "")
        self.assertEqual(s.probe_core_version("/nonexistent/sing-box"), "")
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "sing-box")
            with open(fake, "w") as fh:
                fh.write("#!/bin/sh\necho 'sing-box version 1.11.0'\n"
                         "echo 'Environment: go1.23'\n")
            os.chmod(fake, 0o755)
            self.assertEqual(s.probe_core_version(fake),
                             "sing-box version 1.11.0")

    def test_run_cmd_timeout(self):
        old = s.CMD_TIMEOUT
        s.CMD_TIMEOUT = 0.2
        try:
            with self.assertRaises(RuntimeError) as cm:
                s.run_cmd("sleep 2")
            self.assertIn("timed out", str(cm.exception))
        finally:
            s.CMD_TIMEOUT = old

    def test_merge_drops_stale_host_sections(self):
        # Dallas/ping-only shape: host file from a previous deploy
        # carries route.final -> removed outbound, dns detour to a
        # dead tag, stale experimental stats and unknown sections.
        # Panel sections must win wholesale; only the clash secret
        # and allowlisted/non-WG host pieces survive.
        panel = json.loads(json.dumps(PANEL))
        panel["route"] = {"final": "direct"}
        panel["log"] = {"level": "warning"}
        existing = json.loads(json.dumps(EXISTING))
        existing.update({
            "log": {"level": "debug", "output": "/old/sing.log"},
            "outbounds": [{"type": "block", "tag": "block"},
                          {"type": "direct", "tag": "direct",
                           "domain_resolver": "stale-dns"}],
            "route": {"final": "block",
                      "rules": [{"outbound": "gone"}]},
            "dns": {"servers": [{"tag": "dns-old",
                                 "address": "10.0.0.1",
                                 "detour": "gone"}],
                    "final": "dns-old"},
            "ntp": {"enabled": True, "server": "old.example"},
            "experimental": {
                "clash_api": {"external_controller": "127.0.0.1:9999",
                              "secret": "host-secret"},
                "v2ray_api": {"listen": "127.0.0.1:9998",
                              "stats": {"users": ["stale-user"],
                                        "inbounds": ["gone-in"]}}}})
        m = s.merge_config(panel, existing)
        self.assertEqual(m["route"], {"final": "direct"})
        self.assertEqual(m["outbounds"],
                         [{"type": "direct", "tag": "direct"}])
        self.assertNotIn("dns", m)
        self.assertNotIn("ntp", m)
        self.assertEqual(m["log"], {"level": "warning"})
        self.assertEqual(
            m["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090")
        self.assertEqual(m["experimental"]["clash_api"]["secret"],
                         "host-secret")
        self.assertEqual(m["experimental"]["v2ray_api"]["listen"],
                         "127.0.0.1:10085")
        self.assertNotIn("stale", json.dumps(m))
        self.assertNotIn("gone", json.dumps(m))

    def test_validate_route_refs_and_udp_collisions(self):
        bad = {"inbounds": [], "outbounds": [
            {"type": "direct", "tag": "direct"}],
            "route": {"final": "block"}}
        with self.assertRaises(ValueError):
            s.merge_config(bad, {})
        # Hysteria2 UDP vs WireGuard UDP same number: rejected.
        # MTProto/SS TCP sharing the number is fine.
        cfg = {"inbounds": [
            {"type": "hysteria2", "tag": "hysteria2-in",
             "listen_port": 27623},
            {"type": "shadowsocks", "tag": "ss-in",
             "listen_port": 27623}],
            "endpoints": [{"type": "wireguard", "tag": "wireguard-in",
                           "listen_port": 27623}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}}
        with self.assertRaises(ValueError):
            s.merge_config(cfg, {})
        cfg["endpoints"][0]["listen_port"] = 27635
        m = s.merge_config(cfg, {})
        self.assertEqual(m["route"]["final"], "direct")

    def test_hysteria2_cert_wired_into_install(self):
        # Enabling Hysteria2 with no cert on disk must mint the
        # persistent cert (SAN = panel SNI) before the check gate,
        # verify the panel pin, and report the fingerprint.
        with tempfile.TemporaryDirectory() as d:
            cert = os.path.join(d, "tls", "cert.pem")
            key = os.path.join(d, "tls", "key.pem")
            cfg = {"inbounds": [
                {"type": "hysteria2", "tag": "hysteria2-in",
                 "listen": "::", "listen_port": 27623,
                 "users": [{"name": "a", "password": "pw"}],
                 "tls": {"enabled": True, "alpn": ["h3"],
                         "server_name": "panel.go.altare.global",
                         "certificate_path": cert, "key_path": key},
                 "obfs": {"type": "salamander",
                          "password": "obfs-pw"}}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"final": "direct"}}
            path = os.path.join(d, "singbox.json")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(
                    s.install_config(cfg, path, restart_cmd="true"),
                    "applied")
            self.assertTrue(os.path.exists(cert))
            pin = s.install_config.hysteria2_pin
            self.assertRegex(pin, r"^[0-9a-f]{64}$")
            self.assertIn("pinned_ca256 is not set", err.getvalue())
            self.assertIn(pin, err.getvalue())
            # Correct pin in panel metadata: unchanged, same pin.
            meta = {"pinned_ca256": pin,
                    "sni": "panel.go.altare.global"}
            self.assertEqual(
                s.install_config(cfg, path, restart_cmd="true",
                                 hysteria2_meta=meta), "unchanged")
            # Wrong pin: loud failure, live config untouched.
            with self.assertRaises(ValueError):
                s.install_config(
                    cfg, path, restart_cmd="true",
                    hysteria2_meta={"pinned_ca256": "0" * 64})
            with open(path) as fh:
                self.assertEqual(json.load(fh), cfg)
            # No SNI anywhere: cannot mint/verify, clear error.
            cfg2 = json.loads(json.dumps(cfg))
            del cfg2["inbounds"][0]["tls"]["server_name"]
            with self.assertRaises(ValueError):
                s.ensure_hysteria2_cert(cfg2, {})


    def test_cmd_timeout_env_hardening(self):
        cases = [
            ({}, 25.0), ({"VIREON_SYNC_CMD_TIMEOUT": ""}, 25.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "10"}, 10.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "garbage"}, 25.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "nan"}, 25.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "inf"}, 25.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "0"}, 1.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "-5"}, 1.0),
            ({"VIREON_SYNC_CMD_TIMEOUT": "99999"}, 300.0),
        ]
        for env, want in cases:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(s.cmd_timeout_from_env(env), want, env)

    def test_corrupt_existing_config_recovers(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            for corrupt in ("{not json", "[1,2,3]", '"just a string"'):
                with open(path, "w") as f:
                    f.write(corrupt)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    existing = s.load_existing_config(path)
                self.assertEqual(existing, {})
                self.assertIn("WARNING", err.getvalue())
                merged = s.merge_config(PANEL, existing)
                self.assertEqual(
                    s.install_config(merged, path, restart_cmd="true"),
                    "applied")
                with open(path) as f:
                    self.assertEqual(json.load(f)["inbounds"][0]["tag"],
                                     "vless-in")
            self.assertEqual(
                s.load_existing_config(os.path.join(d, "absent.json")),
                {})

    def test_merge_shape_validation(self):
        # Panel shape errors are clear ValueErrors, not crashes.
        for bad_panel in ({"inbounds": "nope"},
                          {"inbounds": ["nope"]},
                          {"inbounds": [], "endpoints": "nope"},
                          {"inbounds": [], "experimental": "nope"},
                          "not-a-dict"):
            with self.assertRaises(ValueError, msg=repr(bad_panel)):
                s.merge_config(bad_panel, {})
        # Malformed existing host entries are dropped, sync proceeds.
        existing = {"inbounds": ["junk", {"type": "shadowsocks",
                                          "tag": "ss-tcp"}],
                    "endpoints": "junk",
                    "experimental": "junk"}
        m = s.merge_config(PANEL, existing,
                           s.parse_allowlist("ss-tcp"))
        self.assertIn("ss-tcp", [ib["tag"] for ib in m["inbounds"]])

    def test_install_mode_600_and_repair(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "singbox.json")
            merged = s.merge_config(PANEL, {})
            self.assertEqual(
                s.install_config(merged, path, restart_cmd="true"),
                "applied")
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            os.chmod(path, 0o644)
            self.assertEqual(
                s.install_config(merged, path, restart_cmd="true"),
                "unchanged")
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            # Rollback restore is also mode 600.
            newer = json.loads(json.dumps(merged))
            newer["inbounds"][0]["listen_port"] = 11099
            with self.assertRaises(RuntimeError):
                s.install_config(newer, path, restart_cmd="false")
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            with open(path) as f:
                self.assertEqual(json.load(f), merged)


if __name__ == "__main__":
    unittest.main()
