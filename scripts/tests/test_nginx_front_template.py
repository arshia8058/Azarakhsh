import os, re, unittest

TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "..",
                        "installer", "nginx-front.conf.example")
STREAM_TEMPLATE = os.path.join(os.path.dirname(__file__), "..", "..",
                               "installer",
                               "nginx-front-stream.conf.example")


class NginxFrontTemplateTest(unittest.TestCase):
    """The front template must route ONLY via the generated
    vireon-routes.conf (+ decoy fallback). Static per-inbound
    locations caused the 2026-12-22 outage shape: new inbounds had
    no route (decoy/no ping) and duplicates break nginx -t."""

    @classmethod
    def setUpClass(cls):
        with open(TEMPLATE) as fh:
            cls.conf = fh.read()
        # Strip comments: assertions are about real directives.
        cls.body = "\n".join(
            line for line in cls.conf.splitlines()
            if not line.lstrip().startswith("#"))

    def test_includes_generated_routes(self):
        self.assertRegex(
            self.body,
            r"include\s+\S*vireon-routes\.conf\s*;")

    def test_decoy_fallback_and_unknown_sni_reject(self):
        self.assertRegex(self.body, r"location\s+/\s*\{")
        self.assertIn("try_files $uri $uri/ /index.html;", self.body)
        self.assertIn("ssl_reject_handshake on;", self.body)
        self.assertIn("default_server", self.body)

    def test_no_static_inbound_locations(self):
        # The only location in the template is the decoy "/".
        locations = re.findall(r"location\s+(?:=\s*)?(\S+)\s*\{",
                               self.body)
        self.assertEqual(locations, ["/"])
        # No upstream proxying at all: that lives in generated routes.
        self.assertNotIn("proxy_pass", self.body)
        self.assertNotIn("grpc_pass", self.body)
        self.assertNotIn("127.0.0.1:11", self.body)

    def test_no_panel_exposed(self):
        for bad in ("/admin", "/panel", "18080"):
            self.assertNotIn(bad, self.body)

    def test_documents_mtproto_shared_mode_b(self):
        # Mode B (2026-12-22 live fix): HTTPS front blocks move to a
        # loopback-only listen and the stream template owns the
        # public port. The guidance lives in comments, so assert on
        # the full template text, not the stripped body.
        self.assertIn("Mode B", self.conf)
        self.assertIn("127.0.0.1:25236", self.conf)
        self.assertIn("nginx-front-stream.conf.example", self.conf)
        self.assertIn("proto_mtproto_host", self.conf)
        self.assertIn("port_mtproto", self.conf)
        # The stale claim that caused the regression risk is gone.
        self.assertNotIn("MTProto its own port", self.conf)


class NginxFrontStreamTemplateTest(unittest.TestCase):
    """MTProto-shared front (live fix 2026-12-22): the primary
    allocated port does not pass raw TCP, so MTProto shares the
    front port via nginx stream SNI split. A reinstall from source
    must not silently lose this: pin the split's shape here."""

    @classmethod
    def setUpClass(cls):
        with open(STREAM_TEMPLATE) as fh:
            cls.conf = fh.read()
        cls.body = "\n".join(
            line for line in cls.conf.splitlines()
            if not line.lstrip().startswith("#"))

    def test_stream_context_and_ssl_preread(self):
        self.assertIn("stream {}", self.conf)
        self.assertIn("NOT from", self.conf)
        self.assertRegex(self.body, r"ssl_preread\s+on\s*;")
        self.assertRegex(
            self.body,
            r"map\s+\$ssl_preread_server_name\s+\$\w+\s*\{")

    def test_sni_map_mtg_and_default_loopback_front(self):
        # FakeTLS SNI (placeholder domain) -> mtg on loopback.
        self.assertRegex(
            self.body,
            r"[\w.-]*example\.com\s+127\.0\.0\.1:\d+\s*;")
        # Default -> HTTPS front blocks on loopback (mode B port).
        self.assertRegex(
            self.body, r"default\s+127\.0\.0\.1:25236\s*;")
        # Stream server owns the public front port, passes by variable.
        self.assertRegex(self.body, r"listen\s+25235\s*;")
        self.assertRegex(self.body, r"proxy_pass\s+\$\w+\s*;")

    def test_no_proxy_protocol(self):
        # mtg rejects PROXY protocol; the warning must be documented
        # but the directive must never appear.
        self.assertIn("no PROXY protocol", self.conf)
        self.assertNotIn("proxy_protocol", self.body)

    def test_panel_settings_and_honest_status_documented(self):
        for key in ("proto_mtproto_host", "port_mtproto",
                    "proto_mtproto_sni"):
            self.assertIn(key, self.conf)
        self.assertIn("NOT yet phone-verified", self.conf)

    def test_no_real_domain_or_ip(self):
        # Placeholders only: every hostname is example.com-based and
        # every IPv4 literal is loopback.
        for host in re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b",
                               self.body):
            self.assertTrue(host.endswith("example.com"), host)
        for ip in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", self.body):
            self.assertEqual(ip, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
