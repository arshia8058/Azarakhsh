#!/usr/bin/env python3
"""AWG userspace proxy: translation units + simulated handshake
against a mock plain-WireGuard UDP endpoint (no TUN, no core)."""
import os
import socket
import struct
import sys
import threading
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


if __name__ == "__main__":
    unittest.main()
