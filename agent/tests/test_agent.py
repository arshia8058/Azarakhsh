"""Unit/integration tests for vireon_agent with mock Clash API, mock
panel, and a mock V2Ray stats gRPC (h2c) server. No proxy core needed.

Run:  python3 -m unittest discover -s agent/tests -v
"""
import json
import logging
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import vireon_agent as va  # noqa: E402

TOKEN = "test-ingest-token-SECRET"
logging.basicConfig(level=logging.CRITICAL)


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


def clash_conn(cid="conn-1", user="alice", up=0, down=0, start=900,
               ip="203.0.113.7", type_field="vless/vless-in"):
    meta = {"network": "tcp", "type": type_field, "sourceIP": ip,
            "sourcePort": "12345", "destinationIP": "198.51.100.1",
            "destinationPort": "443", "host": "example.com"}
    if user is not None:
        meta["user"] = user
    return {"id": cid, "metadata": meta, "upload": up, "download": down,
            "start": iso(start), "chains": ["direct"], "rule": ""}


class MockPanel:
    def __init__(self):
        self.mode = "ok"           # ok | unauthorized | error500 | drop
        self.disconnect = []
        self.speed_limits = []
        self.enforcements = []
        self.rejected_usernames = []
        self.ingests = []          # list of connection-entry lists
        self.report_ids = []
        self.seen_report_ids = set()
        self.acks = []
        self.ack_payloads = []
        self.tokens_seen = []
        self.unauthorized_after = None  # ingest count after which 401
        self.ingest_requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                outer.tokens_seen.append(self.headers.get("x-vireon-ingest-token"))
                if outer.mode == "drop":
                    self.connection.close()
                    return
                if self.path == "/api/telemetry/ingest":
                    outer.ingest_requests += 1
                    if outer.unauthorized_after is not None and \
                            outer.ingest_requests > outer.unauthorized_after:
                        return self._reply(401, {"error": "unauthorized"})
                if outer.mode == "unauthorized":
                    return self._reply(401, {"error": "unauthorized"})
                if outer.mode == "error500":
                    return self._reply(500, {"error": "boom"})
                payload = json.loads(raw or b"{}")
                if self.path == "/api/telemetry/ingest":
                    conns = payload.get("connections", [])
                    report_id = payload.get("report_id")
                    outer.report_ids.append(report_id)
                    if report_id and report_id in outer.seen_report_ids:
                        # Panel idempotency: replay, do not re-apply.
                        return self._reply(200, {
                            "ok": True, "accepted": len(conns), "rejected": 0,
                            "rejected_usernames": [], "duplicate": True,
                            "disconnect": outer.disconnect,
                            "speed_limits": outer.speed_limits,
                            "server_time": 0})
                    if report_id:
                        outer.seen_report_ids.add(report_id)
                    outer.ingests.append(conns)
                    if "enforcement" in payload:
                        outer.enforcements.append(payload["enforcement"])
                    rejected = [c for c in conns
                                if c["username"] in outer.rejected_usernames]
                    return self._reply(200, {
                        "ok": True,
                        "accepted": len(conns) - len(rejected),
                        "rejected": len(rejected),
                        "rejected_usernames": sorted(
                            {c["username"] for c in rejected}),
                        "disconnect": outer.disconnect,
                        "speed_limits": outer.speed_limits,
                        "server_time": 0,
                    })
                if self.path == "/api/telemetry/ack":
                    outer.acks.append(payload.get("external_ids", []))
                    outer.ack_payloads.append(payload)
                    return self._reply(200, {"ok": True,
                                             "acked": len(payload.get("external_ids", [])),
                                             "unknown": 0})
                return self._reply(404, {})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def all_entries(self):
        return [e for batch in self.ingests for e in batch]

    def total_delta(self, username=None):
        up = down = 0
        for e in self.all_entries():
            if username is None or e["username"] == username:
                up += e["upload_delta"]
                down += e["download_delta"]
        return up, down


class MockClash:
    def __init__(self):
        self.connections = []
        self.delete_mode = "remove"   # remove | keep | error
        self.deleted = []
        self.auth_seen = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, payload=None):
                body = json.dumps(payload or {}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                outer.auth_seen.append(self.headers.get("Authorization"))
                if self.path == "/connections":
                    return self._reply(200, {
                        "downloadTotal": 0, "uploadTotal": 0,
                        "connections": outer.connections, "memory": 0})
                return self._reply(404)

            def do_DELETE(self):
                outer.auth_seen.append(self.headers.get("Authorization"))
                cid = self.path.rsplit("/", 1)[-1]
                outer.deleted.append(cid)
                if outer.delete_mode == "error":
                    return self._reply(500)
                if outer.delete_mode == "remove":
                    outer.connections = [c for c in outer.connections
                                         if c["id"] != cid]
                return self._reply(204)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def closed_port_url():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


class AgentTestBase(unittest.TestCase):
    def setUp(self):
        self.panel = MockPanel()
        self.clash = MockClash()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.panel.stop)
        self.addCleanup(self.clash.stop)
        self.addCleanup(self.tmp.cleanup)

    def make_agent(self, **overrides):
        cfg = va.Config(
            panel_url=overrides.pop("panel_url", self.panel.url),
            ingest_token=TOKEN,
            clash_url=overrides.pop("clash_url", self.clash.url),
            state_file=os.path.join(self.tmp.name, "state.json"),
            **overrides)
        return va.Agent(cfg, stats_fn=overrides.get("_stats_fn")) \
            if "_stats_fn" in overrides else va.Agent(cfg)


class TestClashMapping(AgentTestBase):
    def test_stock_shape_has_no_user_and_is_not_reported(self):
        # Stock sing-box: metadata.type + sourceIP, no user field.
        self.clash.connections = [clash_conn(user=None, up=100, down=200)]
        agent = self.make_agent()
        summary = agent.cycle(now=1000)
        self.assertEqual(summary["unmapped"], 1)
        self.assertEqual(self.panel.all_entries(), [])  # heartbeat only

    def test_inbound_user_map_reports_protocol_and_ip(self):
        self.clash.connections = [clash_conn(user=None, up=100, down=200)]
        agent = self.make_agent(inbound_user_map={"vless-in": "alice"})
        agent.cycle(now=1000)
        entries = self.panel.all_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["username"], "alice")
        self.assertEqual(entries[0]["protocol"], "vless")
        self.assertEqual(entries[0]["ip"], "203.0.113.7")
        # Pre-existing connection first sight: baseline, no lifetime dump.
        self.assertEqual(entries[0]["upload_delta"], 0)

    def test_metadata_user_and_username_map(self):
        self.clash.connections = [clash_conn(user="core-alice", up=10, down=10)]
        agent = self.make_agent(username_map={"core-alice": "alice"})
        agent.cycle(now=1000)
        self.assertEqual(self.panel.all_entries()[0]["username"], "alice")

    def test_invalid_ip_omitted(self):
        self.clash.connections = [clash_conn(ip="not-an-ip")]
        agent = self.make_agent()
        agent.cycle(now=1000)
        self.assertEqual(self.panel.all_entries()[0]["ip"], "")


class TestDeltas(AgentTestBase):
    def test_delta_between_polls_and_ended(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=200, start=900)]
        agent.cycle(now=1000)
        self.clash.connections = [clash_conn(up=150, down=275, start=900)]
        agent.cycle(now=1020)
        self.assertEqual(self.panel.total_delta("alice"), (50, 75))
        self.clash.connections = []
        summary = agent.cycle(now=1040)
        self.assertEqual(summary["ended"], 1)
        last = self.panel.all_entries()[-1]
        self.assertTrue(last["ended"])
        self.assertEqual((last["upload_delta"], last["download_delta"]), (0, 0))

    def test_new_connection_counts_its_totals(self):
        agent = self.make_agent()
        agent.cycle(now=1000)  # empty snapshot
        self.clash.connections = [clash_conn(up=500, down=900, start=1010)]
        agent.cycle(now=1020)
        self.assertEqual(self.panel.total_delta("alice"), (500, 900))

    def test_counter_reset_never_negative(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=1000, down=1000, start=900)]
        agent.cycle(now=1000)
        self.clash.connections = [clash_conn(up=30, down=40, start=900)]
        agent.cycle(now=1020)
        self.assertEqual(self.panel.total_delta("alice"), (30, 40))

    def test_clash_down_does_not_mark_ended(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        agent.clash = va.ClashClient(closed_port_url(), timeout=2)
        summary = agent.cycle(now=1020)
        self.assertFalse(summary["clash_ok"])
        self.assertEqual(summary["ended"], 0)
        self.assertFalse(any(e["ended"] for e in self.panel.all_entries()))

    def test_unknown_user_rejected_and_not_resent(self):
        self.panel.rejected_usernames = ["ghost"]
        agent = self.make_agent()
        self.clash.connections = [clash_conn(user="ghost", up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.clash.connections = [clash_conn(user="ghost", up=160, down=160, start=900)]
        summary = agent.cycle(now=1020)
        self.assertEqual(summary["rejected"], 1)
        self.assertEqual(summary["outbox"], 0)  # processed; not resent
        # Next delta is only the new bytes, rejected bytes are not replayed.
        self.panel.rejected_usernames = []
        self.clash.connections = [clash_conn(user="ghost", up=170, down=170, start=900)]
        agent.cycle(now=1040)
        self.assertEqual(self.panel.all_entries()[-1]["upload_delta"], 10)


class TestPanelFailures(AgentTestBase):
    def test_panel_down_accumulates_then_delivers_once(self):
        agent = self.make_agent(panel_url=closed_port_url())
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.clash.connections = [clash_conn(up=300, down=500, start=900)]
        agent.cycle(now=1030)   # backoff expired, still down, merges
        self.clash.connections = [clash_conn(up=350, down=550, start=900)]
        agent.cycle(now=1100)
        agent.cfg.panel_url = self.panel.url
        agent.cycle(now=1200)   # panel back: one merged delivery
        self.assertEqual(self.panel.total_delta("alice"), (250, 450))
        agent.cycle(now=1220)   # no duplicate on the next cycle
        self.assertEqual(self.panel.total_delta("alice"), (250, 450))

    def test_ambiguous_500_retries_same_report_never_duplicates(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.panel.mode = "error500"
        self.clash.connections = [clash_conn(up=400, down=400, start=900)]
        agent.cycle(now=1020)   # ambiguous: 300/300 may have been applied
        self.assertEqual(len(agent.state.data["pending_reports"]), 1)
        frozen_id = agent.state.data["pending_reports"][0]["report_id"]
        self.panel.mode = "ok"
        self.clash.connections = [clash_conn(up=450, down=450, start=900)]
        agent.cycle(now=1100)   # frozen 300/300 retried verbatim + fresh 50/50
        entries = self.panel.all_entries()
        self.assertEqual(self.panel.total_delta("alice"), (350, 350))
        self.assertIn(frozen_id, self.panel.report_ids)
        self.assertEqual(agent.state.data["pending_reports"], [])
        self.assertTrue(any(not e["ended"] for e in entries))

    def test_401_keeps_outbox_until_token_fixed(self):
        self.panel.mode = "unauthorized"
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        with self.assertLogs("vireon-agent", level="WARNING") as logs:
            agent.cycle(now=1000)
            self.clash.connections = [clash_conn(up=200, down=200, start=900)]
            agent.cycle(now=1030)
        self.assertNotIn(TOKEN, "\n".join(logs.output))
        self.panel.mode = "ok"
        agent.cycle(now=1100)
        self.assertEqual(self.panel.total_delta("alice"), (100, 100))
        self.assertTrue(all(t == TOKEN for t in self.panel.tokens_seen))

    def test_state_survives_agent_restart(self):
        agent = self.make_agent(panel_url=closed_port_url())
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.clash.connections = [clash_conn(up=260, down=260, start=900)]
        agent.cycle(now=1030)
        # New agent process, same state file, panel now up.
        agent2 = self.make_agent()
        agent2.cycle(now=1060)
        self.assertEqual(self.panel.total_delta("alice"), (160, 160))
        self.clash.connections = [clash_conn(up=300, down=300, start=900)]
        agent2.cycle(now=1080)
        self.assertEqual(self.panel.total_delta("alice"), (200, 200))


class TestChunking(AgentTestBase):
    def test_second_chunk_failure_keeps_only_unsent_entries(self):
        agent = self.make_agent()
        outbox = agent.state.data["outbox"]
        for i in range(va.MAX_CONNECTIONS_PER_REPORT + 1):
            outbox[f"c{i:05d}"] = {
                "external_id": f"c{i:05d}", "username": "alice", "ip": "",
                "protocol": "vless", "started_at": 900, "last_seen_at": 1000,
                "upload_delta": 1, "download_delta": 2, "ended": False}
        self.panel.unauthorized_after = 1  # first chunk ok, second 401
        agent.cycle(now=1000)
        # Unsent chunk is frozen as a pending report (outbox drained).
        self.assertEqual(len(agent.state.data["outbox"]), 0)
        self.assertEqual(len(agent.state.data["pending_reports"]), 1)
        self.panel.unauthorized_after = None
        agent.cycle(now=1100)
        self.assertEqual(len(agent.state.data["outbox"]), 0)
        self.assertEqual(len(agent.state.data["pending_reports"]), 0)
        self.assertEqual(self.panel.total_delta("alice"),
                         (va.MAX_CONNECTIONS_PER_REPORT + 1,
                          2 * (va.MAX_CONNECTIONS_PER_REPORT + 1)))


class TestDisconnect(AgentTestBase):
    def test_disconnect_delete_verify_ack(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.panel.disconnect = [{"connection_id": 1, "external_id": "conn-1",
                                  "username": "alice", "reason": "expired"}]
        summary = agent.cycle(now=1020)
        self.assertEqual(self.clash.deleted, ["conn-1"])
        self.assertEqual(self.panel.acks, [["conn-1"]])
        self.assertEqual(summary["acked"], 1)

    def test_no_ack_while_still_live_then_ack_after_close(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.panel.disconnect = [{"connection_id": 1, "external_id": "conn-1",
                                  "username": "alice", "reason": "device_limit"}]
        self.clash.delete_mode = "keep"   # DELETE returns 204 but conn stays
        agent.cycle(now=1020)
        self.assertEqual(self.panel.acks, [])
        self.clash.delete_mode = "remove"
        agent.cycle(now=1040)
        self.assertEqual(self.panel.acks, [["conn-1"]])

    def test_unknown_disconnect_not_acked(self):
        agent = self.make_agent()
        agent.cycle(now=1000)
        self.panel.disconnect = [{"connection_id": 9, "external_id": "other-core-id",
                                  "username": "alice", "reason": "expired"}]
        agent.cycle(now=1020)
        self.assertEqual(self.panel.acks, [])
        self.assertEqual(self.clash.deleted, [])

    def test_already_ended_known_connection_acked(self):
        agent = self.make_agent()
        self.clash.connections = [clash_conn(up=100, down=100, start=900)]
        agent.cycle(now=1000)
        self.clash.connections = []  # closed on its own
        self.panel.disconnect = [{"connection_id": 1, "external_id": "conn-1",
                                  "username": "alice", "reason": "admin_requested"}]
        agent.cycle(now=1020)
        self.assertEqual(self.panel.acks, [["conn-1"]])


class TestV2RayStats(AgentTestBase):
    def make_stats_agent(self, counters_box, **overrides):
        cfg = va.Config(panel_url=self.panel.url, ingest_token=TOKEN,
                        clash_url=self.clash.url,
                        v2ray_stats_addr="127.0.0.1:1",  # stats_fn injected
                        state_file=os.path.join(self.tmp.name, "state.json"),
                        **overrides)
        return va.Agent(cfg, stats_fn=lambda: dict(counters_box[0]))

    def test_stats_deltas_baseline_reset_and_no_double_count(self):
        counters = [{"user>>>alice>>>traffic>>>uplink": 1000,
                     "user>>>alice>>>traffic>>>downlink": 2000,
                     "inbound>>>vless-in>>>traffic>>>uplink": 99999}]
        agent = self.make_stats_agent(counters)
        self.clash.connections = [clash_conn(user="alice", up=500, down=500, start=900)]
        agent.cycle(now=1000)   # baselines: no traffic yet
        self.assertEqual(self.panel.total_delta("alice"), (0, 0))
        counters[0] = {"user>>>alice>>>traffic>>>uplink": 1600,
                       "user>>>alice>>>traffic>>>downlink": 2900}
        self.clash.connections = [clash_conn(user="alice", up=900, down=900, start=900)]
        agent.cycle(now=1020)
        # Stats delta only; Clash presence entry carries zero delta.
        self.assertEqual(self.panel.total_delta("alice"), (600, 900))
        stats_entries = [e for e in self.panel.all_entries()
                         if e["external_id"] == "stats:alice"]
        # first-sight presence (delta 0) + traffic delta entry
        self.assertEqual(len(stats_entries), 2)
        counters[0] = {"user>>>alice>>>traffic>>>uplink": 50,   # core restart
                       "user>>>alice>>>traffic>>>downlink": 60}
        agent.cycle(now=1040)
        self.assertEqual(self.panel.total_delta("alice"), (650, 960))

    def test_stats_presence_idle_then_ends(self):
        # Presence = traffic within the window. Idle polls must NOT
        # re-report with a fresh last_seen (that pinned users online
        # ~240s after disconnect); end exactly once after the window.
        counters = [{"user>>>alice>>>traffic>>>uplink": 100,
                     "user>>>alice>>>traffic>>>downlink": 100}]
        agent = self.make_stats_agent(counters)
        agent.cycle(now=1000)  # baseline
        counters[0] = {"user>>>alice>>>traffic>>>uplink": 300,
                       "user>>>alice>>>traffic>>>downlink": 300}
        agent.cycle(now=1020)  # traffic: presence starts
        agent.cycle(now=1080)  # idle 60s: no re-report
        agent.cycle(now=1140)  # idle 120s: still no re-report
        entries = [e for e in self.panel.all_entries()
                   if e["external_id"] == "stats:alice"]
        self.assertEqual([e["last_seen_at"] for e in entries], [1000, 1020])
        self.assertTrue(all(not e["ended"] for e in entries))
        self.assertEqual(self.panel.total_delta("alice"), (200, 200))
        agent.cycle(now=1200)  # idle 180s: ended once
        agent.cycle(now=1260)  # no repeat
        entries = [e for e in self.panel.all_entries()
                   if e["external_id"] == "stats:alice"]
        self.assertEqual(len(entries), 3)
        self.assertTrue(entries[-1]["ended"])
        self.assertEqual(entries[-1]["last_seen_at"], 1020)

    def test_stats_first_sight_presence_and_stale_map_retry(self):
        # First sight with non-zero counters reports presence at once
        # (delta 0 accounting), so sustained traffic shows online
        # without waiting baseline+poll+UI refresh.
        counters = [{"user>>>alice>>>traffic>>>uplink": 5000,
                     "user>>>alice>>>traffic>>>downlink": 9000}]
        agent = self.make_stats_agent(counters)
        agent.cycle(now=1000)
        entries = [e for e in self.panel.all_entries()
                   if e["external_id"] == "stats:alice"]
        self.assertEqual(len(entries), 1)
        self.assertFalse(entries[0]["ended"])
        self.assertEqual(entries[0]["last_seen_at"], 1000)
        self.assertEqual(self.panel.total_delta("alice"), (0, 0))
        # Stale reverse username_map (alice->user9) rejected by panel:
        # next cycle must fall back to the raw stats name.
        counters2 = [{"user>>>alice>>>traffic>>>uplink": 100,
                      "user>>>alice>>>traffic>>>downlink": 100}]
        agent2 = self.make_stats_agent(
            counters2, username_map={"alice": "user9"})
        self.panel.rejected_usernames = ["user9"]
        agent2.cycle(now=1000)  # baseline; heartbeat learns rejection? no:
        # first-sight presence goes out as user9 and is rejected
        counters2[0] = {"user>>>alice>>>traffic>>>uplink": 400,
                        "user>>>alice>>>traffic>>>downlink": 400}
        agent2.cycle(now=1020)
        names = [e["username"] for e in self.panel.all_entries()
                 if e["external_id"].startswith("stats:")]
        self.assertIn("alice", names)

    def test_stats_poll_failure_defers_without_loss(self):
        counters = [{"user>>>alice>>>traffic>>>uplink": 100,
                     "user>>>alice>>>traffic>>>downlink": 100}]
        state = {"fail": False}

        def stats_fn():
            if state["fail"]:
                raise OSError("connection refused")
            return dict(counters[0])

        cfg = va.Config(panel_url=self.panel.url, ingest_token=TOKEN,
                        clash_url=self.clash.url, v2ray_stats_addr="127.0.0.1:1",
                        state_file=os.path.join(self.tmp.name, "state.json"))
        agent = va.Agent(cfg, stats_fn=stats_fn)
        agent.cycle(now=1000)
        state["fail"] = True
        counters[0] = {"user>>>alice>>>traffic>>>uplink": 400,
                       "user>>>alice>>>traffic>>>downlink": 400}
        agent.cycle(now=1020)
        state["fail"] = False
        agent.cycle(now=1040)
        self.assertEqual(self.panel.total_delta("alice"), (300, 300))

    def test_stats_disconnect_closes_mapped_but_never_acks_stats(self):
        counters = [{"user>>>alice>>>traffic>>>uplink": 100,
                     "user>>>alice>>>traffic>>>downlink": 100}]
        agent = self.make_stats_agent(counters)
        self.clash.connections = [clash_conn(user="alice", up=10, down=10, start=900)]
        agent.cycle(now=1000)
        self.panel.disconnect = [{"connection_id": 2, "external_id": "stats:alice",
                                  "username": "alice", "reason": "volume_exceeded"}]
        agent.cycle(now=1020)
        self.assertEqual(self.clash.deleted, ["conn-1"])
        acked = [x for batch in self.panel.acks for x in batch]
        self.assertIn("conn-1", acked)
        self.assertNotIn("stats:alice", acked)


# --- mock V2Ray stats gRPC server (raw HTTP/2) ---

def _hpack_string(raw, huffman=False):
    if huffman:
        encoded = va.huffman_encode(raw)
        return bytes([0x80 | len(encoded)]) + encoded
    return bytes([len(raw)]) + raw


def _pb_stat(name, value):
    name_raw = name.encode()
    stat = b"\x0a" + va._pb_varint(len(name_raw)) + name_raw \
        + b"\x10" + va._pb_varint(value)
    return b"\x0a" + va._pb_varint(len(stat)) + stat


class MockGrpcStats:
    """One-shot h2c server speaking just enough HTTP/2 + HPACK,
    including Huffman-encoded header names like grpc-go sends."""

    def __init__(self, counters):
        self.counters = counters
        self.request_headers = b""
        self.request_data = b""
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.addr = f"127.0.0.1:{self.sock.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _read_exact(self, conn, buf, count):
        while len(buf) < count:
            chunk = conn.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf[:count], buf[count:]

    def _serve(self):
        conn, _ = self.sock.accept()
        with conn:
            buf = b""
            preface, buf = self._read_exact(conn, buf, len(va._H2_PREFACE))
            assert preface == va._H2_PREFACE
            while True:
                header, buf = self._read_exact(conn, buf, 9)
                length = int.from_bytes(header[0:3], "big")
                frame_type, flags = header[3], header[4]
                payload, buf = self._read_exact(conn, buf, length)
                if frame_type == va._F_HEADERS:
                    self.request_headers += payload
                elif frame_type == va._F_DATA:
                    self.request_data += payload
                    if flags & va._FLAG_END_STREAM:
                        break
            message = b"".join(_pb_stat(k, v) for k, v in self.counters.items())
            grpc_payload = b"\x00" + len(message).to_bytes(4, "big") + message
            resp_headers = b"\x88" + b"\x00" \
                + _hpack_string(b"content-type", huffman=True) \
                + _hpack_string(b"application/grpc", huffman=True)
            trailers = b"\x00" \
                + _hpack_string(b"grpc-status", huffman=True) \
                + _hpack_string(b"0")
            conn.sendall(
                va._h2_frame(va._F_SETTINGS, 0, 0, struct.pack(">HI", 0x3, 65535))
                + va._h2_frame(va._F_HEADERS, va._FLAG_END_HEADERS, 1, resp_headers)
                + va._h2_frame(va._F_DATA, 0, 1, grpc_payload)
                + va._h2_frame(va._F_HEADERS,
                               va._FLAG_END_HEADERS | va._FLAG_END_STREAM, 1, trailers))


class TestGrpcWire(unittest.TestCase):
    def test_query_stats_over_h2c(self):
        server = MockGrpcStats({
            "user>>>alice>>>traffic>>>uplink": 12345,
            "user>>>alice>>>traffic>>>downlink": 67890,
            "user>>>bob>>>traffic>>>uplink": 7,
        })
        stats = va.v2ray_query_stats(server.addr, timeout=5)
        self.assertEqual(stats["user>>>alice>>>traffic>>>uplink"], 12345)
        self.assertEqual(stats["user>>>alice>>>traffic>>>downlink"], 67890)
        self.assertIn(b"StatsService/QueryStats", server.request_headers)
        self.assertIn(b"user>>>", server.request_data)

    def test_huffman_roundtrip(self):
        for text in (b"grpc-status", b"application/grpc", b"content-type",
                     b"hello world 123"):
            self.assertEqual(va.huffman_decode(va.huffman_encode(text)), text)

    def test_hpack_dynamic_table(self):
        decoder = va.HpackDecoder()
        block = b"\x40" + _hpack_string(b"x-custom") + _hpack_string(b"value1")
        self.assertEqual(decoder.decode(block), [("x-custom", "value1")])
        # Index 62 = first dynamic entry.
        self.assertEqual(decoder.decode(bytes([0x80 | 62])),
                         [("x-custom", "value1")])

    def test_parse_user_stat_name(self):
        self.assertEqual(va.parse_user_stat_name("user>>>alice>>>traffic>>>uplink"),
                         ("alice", "uplink"))
        self.assertEqual(va.parse_user_stat_name("user>>>a>>>b>>>traffic>>>downlink"),
                         ("a>>>b", "downlink"))
        self.assertIsNone(va.parse_user_stat_name("inbound>>>x>>>traffic>>>uplink"))


class TestConfig(unittest.TestCase):
    def test_env_token_file_and_maps(self):
        with tempfile.TemporaryDirectory() as tmp:
            token_path = os.path.join(tmp, "token")
            with open(token_path, "w") as fh:
                fh.write("file-token\n")
            cfg = va.Config.from_env({
                "VIREON_PANEL_URL": "http://127.0.0.1:8080/",
                "VIREON_INGEST_TOKEN_FILE": token_path,
                "VIREON_INBOUND_USER_MAP": "vless-in=alice, trojan-in=bob",
                "VIREON_USERNAME_MAP": '{"core-x": "x"}',
            })
            self.assertEqual(cfg.ingest_token, "file-token")
            self.assertEqual(cfg.inbound_user_map,
                             {"vless-in": "alice", "trojan-in": "bob"})
            self.assertNotIn("file-token", json.dumps(cfg.redacted()))

    def test_validation(self):
        with self.assertRaises(ValueError):
            va.Config.from_env({"VIREON_INGEST_TOKEN": "x"})
        with self.assertRaises(ValueError):
            va.Config.from_env({"VIREON_PANEL_URL": "http://127.0.0.1:1",
                                "VIREON_INGEST_TOKEN": "x",
                                "VIREON_TRAFFIC_SOURCE": "v2ray"})

    def test_expand_chunk_splits_huge_delta(self):
        entry = {"external_id": "c1", "username": "alice", "ip": "",
                 "protocol": "", "started_at": 1, "last_seen_at": 2,
                 "upload_delta": va.MAX_DELTA + 5, "download_delta": 7,
                 "ended": True}
        pieces = va.Agent._expand_chunk([entry])
        self.assertEqual(sum(p["upload_delta"] for p in pieces),
                         va.MAX_DELTA + 5)
        self.assertTrue(pieces[-1]["ended"])
        self.assertFalse(any(p["ended"] for p in pieces[:-1]))



class _FakeSudoku:
    def __init__(self, box):
        self.box = box
    def get_users(self):
        if isinstance(self.box[0], Exception):
            raise self.box[0]
        return [dict(u) for u in self.box[0]]


class TestSudokuStats(AgentTestBase):
    def make_sudoku_agent(self, box, **overrides):
        cfg = va.Config(panel_url=self.panel.url, ingest_token=TOKEN,
                        clash_url="", sudoku_url="http://127.0.0.1:19090",
                        sudoku_secret="ctl-secret",
                        state_file=os.path.join(self.tmp.name, "state.json"),
                        **overrides)
        return va.Agent(cfg, sudoku_client=_FakeSudoku(box))

    def test_baseline_delta_reset_and_presence_end(self):
        box = [[{"name": "alice", "conns": 1,
                 "up_total": 1000, "down_total": 2000}]]
        agent = self.make_sudoku_agent(box)
        agent.cycle(now=1000)  # first sight: presence, delta 0
        self.assertEqual(self.panel.total_delta("alice"), (0, 0))
        box[0] = [{"name": "alice", "conns": 1,
                   "up_total": 1600, "down_total": 2900}]
        agent.cycle(now=1020)
        self.assertEqual(self.panel.total_delta("alice"), (600, 900))
        entries = [e for e in self.panel.all_entries()
                   if e["external_id"] == "sudoku:alice"]
        self.assertTrue(entries)
        self.assertTrue(all(e["protocol"] == "sudoku" for e in entries))
        box[0] = [{"name": "alice", "conns": 0,   # sidecar restart
                   "up_total": 50, "down_total": 60}]
        agent.cycle(now=1040)
        self.assertEqual(self.panel.total_delta("alice"), (650, 960))
        box[0] = []  # revoked: presence ends once
        agent.cycle(now=1060)
        agent.cycle(now=1080)
        entries = [e for e in self.panel.all_entries()
                   if e["external_id"] == "sudoku:alice"]
        self.assertTrue(entries[-1]["ended"])
        self.assertEqual(
            sum(1 for e in entries if e["ended"]), 1)

    def test_poll_failure_defers_without_loss(self):
        box = [[{"name": "alice", "conns": 1,
                 "up_total": 100, "down_total": 100}]]
        agent = self.make_sudoku_agent(box)
        agent.cycle(now=1000)
        box[0] = OSError("connection refused")
        agent.cycle(now=1020)
        box[0] = [{"name": "alice", "conns": 1,
                   "up_total": 400, "down_total": 450}]
        agent.cycle(now=1040)
        self.assertEqual(self.panel.total_delta("alice"), (300, 350))

    def test_client_parses_official_shape_and_sends_bearer(self):
        seen = {}
        orig = va.http_request
        def fake(method, url, headers=None, body=None, timeout=10.0,
                 tls_insecure=False):
            seen.update(method=method, url=url, headers=headers)
            payload = {"count": 1, "active": 1, "up": 0, "down": 0,
                       "users": [{"name": "alice", "blocked": False,
                                  "exceeded": False, "conns": 2,
                                  "up": 1, "down": 2, "upTotal": 300,
                                  "downTotal": 400, "used": 700,
                                  "limit": 0}]}
            return 200, {}, json.dumps(payload).encode()
        va.http_request = fake
        try:
            users = va.SudokuClient("http://127.0.0.1:19090",
                                    "ctl-secret").get_users()
        finally:
            va.http_request = orig
        self.assertEqual(users, [{"name": "alice", "conns": 2,
                                  "up_total": 300, "down_total": 400}])
        self.assertTrue(seen["url"].endswith("/users"))
        self.assertEqual(seen["headers"]["Authorization"],
                         "Bearer ctl-secret")

    def test_config_env_sudoku_only_is_valid(self):
        cfg = va.Config.from_env({
            "VIREON_PANEL_URL": "http://127.0.0.1:8080",
            "VIREON_INGEST_TOKEN": "x",
            "VIREON_CLASH_URL": "",
            "VIREON_SUDOKU_URL": "http://127.0.0.1:19090/",
            "VIREON_SUDOKU_SECRET": "ctl-secret",
        })
        self.assertEqual(cfg.sudoku_url, "http://127.0.0.1:19090")
        self.assertNotIn("ctl-secret", json.dumps(cfg.redacted()))


if __name__ == "__main__":
    unittest.main()


class TestSpeedLimits(AgentTestBase):
    def test_bucket_math(self):
        # 800 kbps = 100_000 B/s; burst = max(128KiB, 5s) = 500_000.
        bucket, over = va.bucket_consume(None, 800, 400_000, now=1000)
        self.assertFalse(over)
        bucket, over = va.bucket_consume(bucket, 800, 200_000, now=1000)
        self.assertTrue(over)  # 600k > 500k burst
        # Debt refills at rate: after 1s still over with no traffic...
        bucket, over = va.bucket_consume(bucket, 800, 0, now=1000.5)
        self.assertTrue(over)
        # ...after enough time it recovers.
        bucket, over = va.bucket_consume(bucket, 800, 0, now=1003)
        self.assertFalse(over)
        # Unlimited never over.
        self.assertEqual(va.bucket_consume(None, 0, 10**9, now=0), (None, False))

    def test_police_closes_over_limit_mapped_user(self):
        self.panel.speed_limits = [
            {"username": "alice", "up_kbps": 0, "down_kbps": 800}]
        self.clash.connections = [clash_conn(user="alice", down=0)]
        agent = self.make_agent()
        agent.cycle(now=1000)  # learns limits, baseline
        self.assertEqual(self.clash.deleted, [])
        # 2 MB in one poll >> 500 KB burst at 800 kbps.
        self.clash.connections = [clash_conn(user="alice", down=2_000_000)]
        summary = agent.cycle(now=1020)
        self.assertEqual(self.clash.deleted, ["conn-1"])
        self.assertEqual(summary["speed_closed"], 1)
        report = self.panel.enforcements[-1]
        self.assertEqual(report["enforced_users"], ["alice"])
        self.assertEqual(report["unenforced_users"], [])

    def test_unmapped_shared_inbound_reported_unenforced(self):
        self.panel.speed_limits = [
            {"username": "alice", "up_kbps": 800, "down_kbps": 800}]
        # Stock sing-box: no user field, no inbound map.
        self.clash.connections = [clash_conn(user=None, down=5_000_000)]
        agent = self.make_agent()
        agent.cycle(now=1000)
        agent.cycle(now=1020)
        report = self.panel.enforcements[-1]
        self.assertEqual(report["mode"], "none")
        self.assertEqual(report["unenforced_users"], ["alice"])
        self.assertEqual(self.clash.deleted, [])  # never guess whose conn

    def test_tc_commands_shape_peer_ip_both_directions(self):
        cmds = va.build_tc_commands(
            "wg0", {"alice": "10.66.0.2", "bob": "bad-ip"},
            {"alice": {"up_kbps": 1000, "down_kbps": 5000},
             "bob": {"up_kbps": 1000, "down_kbps": 1000},
             "carol": {"up_kbps": 1000, "down_kbps": 1000}})
        flat = [" ".join(c) for c in cmds]
        self.assertTrue(any("dev wg0" in c and "5000kbit" in c for c in flat))
        self.assertTrue(any("match ip dst 10.66.0.2/32" in c for c in flat))
        self.assertTrue(any("dev ifb0" in c and "1000kbit" in c for c in flat))
        self.assertTrue(any("match ip src 10.66.0.2/32" in c for c in flat))
        self.assertFalse(any("bad-ip" in c for c in flat))

    def test_tc_applied_via_runner_and_reported(self):
        applied = []
        self.panel.speed_limits = [
            {"username": "alice", "up_kbps": 1000, "down_kbps": 5000}]
        cfg = va.Config(panel_url=self.panel.url, ingest_token=TOKEN,
                        clash_url=self.clash.url,
                        state_file=os.path.join(self.tmp.name, "state.json"),
                        tc_interface="wg0",
                        tc_user_ips={"alice": "10.66.0.2"})
        agent = va.Agent(cfg, tc_runner=lambda cmds: applied.append(cmds))
        # Pretend tc exists and we are root.
        orig_which, orig_euid = va.shutil.which, getattr(va.os, "geteuid", None)
        va.shutil.which = lambda name: "/usr/sbin/" + name
        va.os.geteuid = lambda: 0
        try:
            agent.cycle(now=1000)   # learns limits
            agent.cycle(now=1020)   # applies tc
            agent.cycle(now=1040)   # signature unchanged: no reapply
        finally:
            va.shutil.which = orig_which
            if orig_euid is not None:
                va.os.geteuid = orig_euid
        self.assertEqual(len(applied), 1)
        report = self.panel.enforcements[-1]
        self.assertEqual(report["enforced_users"], ["alice"])
        self.assertIn("tc", report["mode"])
