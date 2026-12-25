#!/usr/bin/env python3
"""AWG userspace proxy: translation units + simulated handshake
against a mock plain-WireGuard UDP endpoint (no TUN, no core)."""
import base64
import hashlib
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import awg_proxy  # noqa: E402

P = awg_proxy.AwgParams(s1=37, s2=71, h1=111111, h2=222222,
                        h3=333333, h4=444444, listen_port=25410)


def wg_packet(msg_type, size, fill=0xAB):
    return struct.pack("<I", msg_type) + bytes([fill]) * (size - 4)


def awg_packet(header, size, padding=0, fill=0xAB):
    body = struct.pack("<I", header) + bytes([fill]) * (size - 4)
    return b"\x5a" * padding + body


class Translation(unittest.TestCase):
    def test_init_strips_padding_and_header(self):
        plain = awg_proxy.client_to_wg(awg_packet(P.h1, 148, P.s1), P)
        self.assertEqual(plain, wg_packet(1, 148))

    def test_response_client_message(self):
        # H2 handshake response from a client (responder/rekey):
        # S2 padding stripped, type H2 -> 2.
        plain = awg_proxy.client_to_wg(awg_packet(P.h2, 92, P.s2), P)
        self.assertEqual(plain, wg_packet(2, 92))
        # Wrong padding length / header dropped as junk.
        self.assertIsNone(awg_proxy.client_to_wg(awg_packet(P.h2, 92, 0), P))
        self.assertIsNone(awg_proxy.client_to_wg(
            awg_packet(999999, 92, P.s2), P))

    def test_transport_header(self):
        plain = awg_proxy.client_to_wg(awg_packet(P.h4, 64), P)
        self.assertEqual(plain, wg_packet(4, 64))

    def test_junk_dropped(self):
        for junk in (os.urandom(40), os.urandom(120),
                     wg_packet(1, 148),            # plain WG init
                     awg_packet(P.h1, 148, 0),     # missing padding
                     awg_packet(999999, 148, P.s1),  # wrong header
                     b"", b"\x01\x02"):
            self.assertIsNone(awg_proxy.client_to_wg(junk, P), junk[:8])

    def test_response_gets_padding_and_header(self):
        out = awg_proxy.wg_to_client(wg_packet(2, 92), P,
                                     rand=lambda n: b"\x11" * n)
        self.assertEqual(out, b"\x11" * P.s2 + awg_packet(P.h2, 92))

    def test_cookie_and_transport_replies(self):
        self.assertEqual(awg_proxy.wg_to_client(wg_packet(3, 64), P),
                         awg_packet(P.h3, 64))
        self.assertEqual(awg_proxy.wg_to_client(wg_packet(4, 32), P),
                         awg_packet(P.h4, 32))
        self.assertIsNone(awg_proxy.wg_to_client(b"\x09" * 40, P))

    def test_parse_conf(self):
        conf = ("[Interface]\nPrivateKey = x\nListenPort = 25410\n"
                "# VireonWGUpstreamPort = 25235\n"
                "Jc = 6\nJmin = 50\nJmax = 120\nS1 = 37\nS2 = 71\n"
                "H1 = 111111\nH2 = 222222\nH3 = 333333\nH4 = 444444\n")
        params, upstream = awg_proxy.parse_awg_conf(conf)
        self.assertEqual((params.s1, params.h4, params.listen_port),
                         (37, 444444, 25410))
        self.assertEqual(upstream, 25235)


def expected_mac1(recipient_public, prefix):
    key = hashlib.blake2s(b"mac1----" + recipient_public,
                          digest_size=32).digest()
    return hashlib.blake2s(prefix, digest_size=16, key=key).digest()


SERVER_PRIV = bytes(range(1, 33))
CLIENT_PRIV = bytes(range(101, 133))
BASE9 = (9).to_bytes(32, "little")
SERVER_PUB = awg_proxy.x25519(SERVER_PRIV, BASE9)
CLIENT_PUB = awg_proxy.x25519(CLIENT_PRIV, BASE9)
PK = awg_proxy.AwgParams(s1=37, s2=71, h1=111111, h2=222222,
                         h3=333333, h4=444444, listen_port=25410,
                         server_private=SERVER_PRIV,
                         peer_publics=[CLIENT_PUB])


def build_init(client_pub=None):
    """Real Noise IK initiation (plain WG form) from CLIENT to
    SERVER, built with the module primitives as a mock client."""
    eph_priv = bytes(range(201, 233))
    eph_pub = awg_proxy.x25519(eph_priv, BASE9)
    ck = awg_proxy._hash(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
    h = awg_proxy._hash(ck + b"WireGuard v1 zx2c4 Jason@zx2c4.com")
    h = awg_proxy._hash(h + SERVER_PUB)
    h = awg_proxy._hash(h + eph_pub)
    ck, k = awg_proxy._hkdf2(ck, awg_proxy.x25519(eph_priv, SERVER_PUB))

    def aead_encrypt(key, nonce, plaintext, ad):
        body = awg_proxy._chacha20_xor(key, 1, nonce, plaintext)
        poly_key = awg_proxy._chacha20_block(key, 0, nonce)[:32]
        pad = lambda x: b"\x00" * ((16 - len(x) % 16) % 16)  # noqa: E731
        mac_data = (ad + pad(ad) + body + pad(body)
                    + struct.pack("<QQ", len(ad), len(body)))
        return body + awg_proxy._poly1305_mac(poly_key, mac_data)

    enc_static = aead_encrypt(k, b"\x00" * 12, client_pub or CLIENT_PUB, h)
    packet = (struct.pack("<I", 1) + b"\x07\x00\x00\x00" + eph_pub
              + enc_static + b"\x00" * 28 + b"\x00" * 32)
    assert len(packet) == 148
    return packet


class Mac1(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        # RFC 7748 Alice: private -> public.
        alice_priv = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        alice_pub = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(awg_proxy.x25519(alice_priv, BASE9), alice_pub)

    def test_init_mac1_recomputed_for_server(self):
        plain_init = build_init()
        # AWG client: mac1 over obfuscated (padding + H1) packet.
        obfuscated = bytearray(b"\x5a" * PK.s1
                               + struct.pack("<I", PK.h1) + plain_init[4:])
        obfuscated[PK.s1 + 116:PK.s1 + 132] = expected_mac1(
            SERVER_PUB, bytes(obfuscated[:PK.s1 + 116]))
        out = awg_proxy.client_to_wg(bytes(obfuscated), PK)
        self.assertEqual(out[:116], plain_init[:116])
        self.assertEqual(out[116:132],
                         expected_mac1(SERVER_PUB, out[:116]))
        self.assertNotEqual(out[116:132],
                            bytes(obfuscated[PK.s1 + 116:PK.s1 + 132]))

    def test_peer_identified_from_init(self):
        peer = awg_proxy.peer_public_from_init(build_init(), SERVER_PRIV,
                                               SERVER_PUB)
        self.assertEqual(peer, CLIENT_PUB)

    def test_response_mac1_recomputed_for_peer(self):
        plain_resp = wg_packet(2, 92, 0xCD)
        out = awg_proxy.wg_to_client(plain_resp, PK,
                                     rand=lambda n: b"\x11" * n,
                                     peer_public=CLIENT_PUB)
        self.assertEqual(len(out), PK.s2 + 92)
        self.assertEqual(out[PK.s2 + 60:PK.s2 + 76],
                         expected_mac1(CLIENT_PUB, out[:PK.s2 + 60]))
        # Without a known peer the packet is passed through as-is.
        out2 = awg_proxy.wg_to_client(plain_resp, PK,
                                      rand=lambda n: b"\x11" * n)
        self.assertEqual(out2[PK.s2 + 60:PK.s2 + 76], b"\xcd" * 16)

    def test_parse_conf_keys(self):
        conf = ("[Interface]\nPrivateKey = "
                + base64.b64encode(SERVER_PRIV).decode()
                + "\nListenPort = 25410\nS1 = 37\nS2 = 71\n"
                "H1 = 111111\nH2 = 222222\nH3 = 333333\nH4 = 444444\n"
                "\n[Peer]\nPublicKey = "
                + base64.b64encode(CLIENT_PUB).decode()
                + "\nAllowedIPs = 10.66.0.8/32\n")
        params, _ = awg_proxy.parse_awg_conf(conf)
        self.assertEqual(params.server_public, SERVER_PUB)
        self.assertEqual(params.peer_publics, (CLIENT_PUB,))


class SimulatedHandshake(unittest.TestCase):
    def test_simulated_handshake_against_mock_wg(self):
        """Full AWG exchange chained through the translation layer
        against a mock plain-WG endpoint (junk -> init -> response
        -> transport both ways). Runs anywhere, incl. hosts where
        UDP send is blocked."""
        def mock_wg(plain):
            msg_type = struct.unpack_from("<I", plain)[0]
            if msg_type == 1:
                return wg_packet(2, 92, 0xCD)
            if msg_type == 4:
                return wg_packet(4, len(plain), 0xEF)
            return None

        # Junk packets never reach the mock.
        for size in (50, 90, 120):
            self.assertIsNone(awg_proxy.client_to_wg(os.urandom(size), P))
        # Init -> mock sees plain WG -> response re-obfuscated.
        plain_init = awg_proxy.client_to_wg(awg_packet(P.h1, 148, P.s1), P)
        self.assertEqual(plain_init, wg_packet(1, 148))
        response = awg_proxy.wg_to_client(mock_wg(plain_init), P)
        self.assertEqual(len(response), P.s2 + 92)
        self.assertEqual(struct.unpack_from("<I", response, P.s2)[0], P.h2)
        # Transport both ways.
        plain_data = awg_proxy.client_to_wg(awg_packet(P.h4, 80), P)
        data = awg_proxy.wg_to_client(mock_wg(plain_data), P)
        self.assertEqual(data, awg_packet(P.h4, 80, fill=0xEF))

    def test_full_exchange_through_proxy(self):
        # Live UDP relay; skipped where the host blocks UDP send
        # (the Muse VM does — run this on the sandbox instead).
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        try:
            probe.sendto(b"x", probe.getsockname())
        except PermissionError:
            self.skipTest("UDP send blocked on this host")
        finally:
            probe.close()
        # Mock plain WG server: asserts it only ever sees plain WG,
        # answers init with a response, echoes transport payloads.
        mock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mock.bind(("127.0.0.1", 0))
        mock.settimeout(5)
        seen = []

        def mock_wg():
            while True:
                try:
                    packet, addr = mock.recvfrom(65535)
                except (socket.timeout, OSError):
                    return
                seen.append(packet)
                msg_type = struct.unpack_from("<I", packet)[0]
                if msg_type == 1:
                    mock.sendto(wg_packet(2, 92, 0xCD), addr)
                elif msg_type == 4:
                    mock.sendto(wg_packet(4, len(packet), 0xEF), addr)

        threading.Thread(target=mock_wg, daemon=True).start()

        ready = threading.Event()
        proxy_addr = {}

        def on_ready(sock):
            proxy_addr["addr"] = sock.getsockname()
            ready.set()

        threading.Thread(
            target=awg_proxy.serve,
            args=(P, ("127.0.0.1", 0), mock.getsockname()),
            kwargs={"ttl": 30, "ready": on_ready}, daemon=True).start()
        self.assertTrue(ready.wait(5))

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(5)
        # Junk packets first, like a real AWG client (Jc of them).
        for size in (50, 90, 120):
            client.sendto(os.urandom(size), proxy_addr["addr"])
        # Handshake initiation.
        client.sendto(awg_packet(P.h1, 148, P.s1), proxy_addr["addr"])
        response, _ = client.recvfrom(65535)
        self.assertEqual(len(response), P.s2 + 92)
        self.assertEqual(struct.unpack_from("<I", response, P.s2)[0], P.h2)
        self.assertEqual(response[P.s2 + 4:], bytes([0xCD]) * 88)
        # Transport data both ways.
        client.sendto(awg_packet(P.h4, 80), proxy_addr["addr"])
        data, _ = client.recvfrom(65535)
        self.assertEqual(data, awg_packet(P.h4, 80, fill=0xEF))
        # Mock only ever saw plain WG (junk never reached it).
        self.assertEqual([struct.unpack_from("<I", p)[0] for p in seen],
                         [1, 4])
        client.close()
        mock.close()


    def test_session_cap_drops_new_clients(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        try:
            probe.sendto(b"x", probe.getsockname())
        except PermissionError:
            self.skipTest("UDP send blocked on this host")
        finally:
            probe.close()
        mock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mock.bind(("127.0.0.1", 0))
        mock.settimeout(5)

        def mock_wg():
            while True:
                try:
                    packet, addr = mock.recvfrom(65535)
                except (socket.timeout, OSError):
                    return
                if struct.unpack_from("<I", packet)[0] == 1:
                    mock.sendto(wg_packet(2, 92, 0xCD), addr)

        threading.Thread(target=mock_wg, daemon=True).start()
        ready = threading.Event()
        proxy_addr = {}
        threading.Thread(
            target=awg_proxy.serve,
            args=(P, ("127.0.0.1", 0), mock.getsockname()),
            kwargs={"ttl": 30, "ready": lambda sock: (
                proxy_addr.update(addr=sock.getsockname()), ready.set()),
                "max_sessions": 1},
            daemon=True).start()
        self.assertTrue(ready.wait(5))

        first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        first.settimeout(5)
        first.sendto(awg_packet(P.h1, 148, P.s1), proxy_addr["addr"])
        response, _ = first.recvfrom(65535)  # first client admitted
        self.assertEqual(struct.unpack_from("<I", response, P.s2)[0], P.h2)

        second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        second.settimeout(1)
        second.sendto(awg_packet(P.h1, 148, P.s1), proxy_addr["addr"])
        with self.assertRaises((socket.timeout, TimeoutError)):
            second.recvfrom(65535)  # cap=1: dropped, no session/socket
        first.close(); second.close(); mock.close()




class PeerAcceptanceAndReload(unittest.TestCase):
    """Stale awg0.conf peer list must not break reply mac1:
    sing-box authenticates, the proxy only needs the decrypted
    peer public key for mac1."""

    def _params(self, peer_publics):
        return awg_proxy.AwgParams(
            s1=37, s2=71, h1=111111, h2=222222, h3=333333,
            h4=444444, listen_port=25410,
            server_private=SERVER_PRIV, peer_publics=peer_publics)

    def test_unknown_peer_accepted_for_mac1(self):
        # Peer absent from the conf list (stale conf): still set.
        for peers in ([], [bytes(32)]):
            params = self._params(peers)
            session = awg_proxy.Session(("192.0.2.1", 1234), None)
            self.assertTrue(awg_proxy.update_session_peer(
                session, build_init(), params))
            self.assertEqual(session.peer_public, CLIENT_PUB)
            out = awg_proxy.wg_to_client(
                wg_packet(2, 92, 0xCD), params,
                rand=lambda n: b"\x11" * n,
                peer_public=session.peer_public)
            self.assertEqual(
                out[params.s2 + 60:params.s2 + 76],
                expected_mac1(CLIENT_PUB, out[:params.s2 + 60]))

    def test_new_init_replaces_and_bad_init_clears_peer(self):
        params = self._params([CLIENT_PUB])
        session = awg_proxy.Session(("192.0.2.1", 1234), None)
        other_pub = awg_proxy.x25519(bytes(range(51, 83)), BASE9)
        self.assertTrue(awg_proxy.update_session_peer(
            session, build_init(), params))
        self.assertEqual(session.peer_public, CLIENT_PUB)
        # A different peer behind the same NAT address replaces it.
        self.assertTrue(awg_proxy.update_session_peer(
            session, build_init(other_pub), params))
        self.assertEqual(session.peer_public, other_pub)
        # Undecryptable initiation clears instead of keeping stale.
        garbage = struct.pack("<I", 1) + os.urandom(144)
        self.assertFalse(awg_proxy.update_session_peer(
            session, garbage, params))
        self.assertIsNone(session.peer_public)

    def test_reload_peers_on_mtime_change(self):
        def conf(peer_pub, s1=37):
            return ("[Interface]\nPrivateKey = "
                    + base64.b64encode(SERVER_PRIV).decode()
                    + f"\nListenPort = 25410\nS1 = {s1}\nS2 = 71\n"
                    "H1 = 111111\nH2 = 222222\nH3 = 333333\n"
                    "H4 = 444444\n\n[Peer]\nPublicKey = "
                    + base64.b64encode(peer_pub).decode() + "\n")
        other_pub = awg_proxy.x25519(bytes(range(51, 83)), BASE9)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "awg0.conf")
            with open(path, "w") as f:
                f.write(conf(CLIENT_PUB))
            params, _ = awg_proxy.parse_awg_conf(conf(CLIENT_PUB))
            mtime = os.stat(path).st_mtime
            # Unchanged mtime: no reload.
            self.assertEqual(
                awg_proxy.maybe_reload_peers(params, path, mtime),
                (mtime, False))
            # Changed conf (new peer, different S1): only the peer
            # list swaps; live obfuscation params stay put.
            with open(path, "w") as f:
                f.write(conf(other_pub, s1=99))
            os.utime(path, (mtime + 10, mtime + 10))
            new_mtime, reloaded = awg_proxy.maybe_reload_peers(
                params, path, mtime)
            self.assertTrue(reloaded)
            self.assertEqual(new_mtime, mtime + 10)
            self.assertEqual(params.peer_publics, (other_pub,))
            self.assertEqual(params.s1, 37)
            # Broken conf raises and keeps the old list.
            with open(path, "w") as f:
                f.write("garbage")
            os.utime(path, (mtime + 20, mtime + 20))
            with self.assertRaises(Exception):
                awg_proxy.maybe_reload_peers(params, path, new_mtime)
            self.assertEqual(params.peer_publics, (other_pub,))

    def test_format_stats_counts_only(self):
        line = awg_proxy.format_stats(
            {"sessions_total": 3, "junk_dropped": 7, "to_wg": 5,
             "bytes_to_wg": 740, "to_client": 4,
             "bytes_to_client": 652, "session_cap_dropped": 1,
             "conf_reloads": 2, "conf_reload_errors": 1}, 2)
        for want in ("sessions_active=2", "sessions_total=3",
                     "junk_dropped=7", "to_wg=5", "to_client=4",
                     "conf_reloads=2"):
            self.assertIn(want, line)
        self.assertNotIn("192.0.2", line)
        self.assertNotIn(base64.b64encode(CLIENT_PUB).decode(), line)

    def test_serve_logs_first_packets_and_stats(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        try:
            probe.sendto(b"x", probe.getsockname())
        except PermissionError:
            self.skipTest("UDP send blocked on this host")
        finally:
            probe.close()
        mock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mock.bind(("127.0.0.1", 0))
        mock.settimeout(5)

        def mock_wg():
            while True:
                try:
                    packet, addr = mock.recvfrom(65535)
                except (socket.timeout, OSError):
                    return
                if struct.unpack_from("<I", packet)[0] == 1:
                    mock.sendto(wg_packet(2, 92, 0xCD), addr)

        threading.Thread(target=mock_wg, daemon=True).start()
        logs = []
        ready = threading.Event()
        proxy_addr = {}
        threading.Thread(
            target=awg_proxy.serve,
            args=(PK, ("127.0.0.1", 0), mock.getsockname()),
            kwargs={"ttl": 30, "stats_interval": 0.2,
                    "log": logs.append,
                    "ready": lambda sock: (
                        proxy_addr.update(addr=sock.getsockname()),
                        ready.set())},
            daemon=True).start()
        self.assertTrue(ready.wait(5))
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(5)
        client.sendto(os.urandom(50), proxy_addr["addr"])  # junk
        client.sendto(awg_packet(PK.h1, 148, PK.s1), proxy_addr["addr"])
        client.recvfrom(65535)
        deadline = time.time() + 5
        while time.time() < deadline and not any(
                "awg-proxy stats" in line for line in logs):
            time.sleep(0.05)
        joined = "\n".join(logs)
        self.assertIn("first junk packet dropped", joined)
        self.assertIn("session start dir=client->wg", joined)
        self.assertIn("session first reply dir=wg->client", joined)
        self.assertIn("awg-proxy stats", joined)
        self.assertIn("junk_dropped=1", joined)
        # No client IP, no key material in any log line. (The
        # listening line carries the listen/upstream addresses,
        # which are server-side config, not client data.)
        for line in logs:
            if "listening" in line:
                continue
            self.assertNotIn("127.0.0.1", line)
        self.assertNotIn(base64.b64encode(CLIENT_PUB).decode(), joined)
        client.close()
        mock.close()

if __name__ == "__main__":
    unittest.main()
