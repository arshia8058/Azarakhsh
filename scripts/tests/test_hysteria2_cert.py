import contextlib
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import hysteria2_cert


class Hysteria2CertTest(unittest.TestCase):
    def test_generate_persistent_and_pin_only_output(self):
        with tempfile.TemporaryDirectory() as d:
            cert = os.path.join(d, "tls", "cert.pem")
            key = os.path.join(d, "tls", "key.pem")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = hysteria2_cert.main(
                    ["--sni", "example.org", "--cert", cert, "--key", key])
            self.assertEqual(rc, 0)
            lines = out.getvalue().strip().splitlines()
            self.assertEqual(len(lines), 1, "fingerprint only on stdout")
            self.assertRegex(lines[0], r"^pinnedCA256=[0-9a-f]{64}$")
            pin = lines[0].split("=", 1)[1]
            self.assertNotIn("PRIVATE KEY", out.getvalue())
            # Key is owner-only; cert carries CN/SAN = SNI.
            self.assertEqual(oct(os.stat(key).st_mode & 0o777), "0o600")
            text = subprocess.run(
                ["openssl", "x509", "-in", cert, "-noout", "-subject",
                 "-ext", "subjectAltName"],
                capture_output=True, text=True, check=True).stdout
            self.assertIn("example.org", text)
            # Persistent: second run reuses, same pin, no regeneration.
            with open(cert, "rb") as f:
                before = f.read()
            pin2 = hysteria2_cert.ensure_cert("example.org", cert, key)
            self.assertEqual(pin2, pin)
            with open(cert, "rb") as f:
                self.assertEqual(f.read(), before)

    def test_partial_and_invalid_refused(self):
        with tempfile.TemporaryDirectory() as d:
            cert = os.path.join(d, "cert.pem")
            key = os.path.join(d, "key.pem")
            with open(cert, "w") as f:
                f.write("placeholder\n")
            with self.assertRaises(RuntimeError):
                hysteria2_cert.ensure_cert("example.org", cert, key)
            self.assertFalse(os.path.exists(key))
            for bad in ["", "not a host", "192.0.2.1", "-bad.example.org",
                        "example.org/path"]:
                with self.assertRaises(ValueError, msg=bad):
                    hysteria2_cert.ensure_cert(bad, cert + "2", key + "2")


    def test_existing_cert_wrong_sni_refused(self):
        # Stale cert from a previous host/domain: pin would match
        # the file but SNI would not match the link. Refuse reuse
        # instead of silently breaking QUIC clients.
        with tempfile.TemporaryDirectory() as d:
            cert = os.path.join(d, "cert.pem")
            key = os.path.join(d, "key.pem")
            hysteria2_cert.ensure_cert("old.example.org", cert, key)
            with self.assertRaises(RuntimeError):
                hysteria2_cert.ensure_cert("new.example.org", cert, key)


if __name__ == "__main__":
    unittest.main()
