#!/usr/bin/env python3
"""AZARAKHSH core telemetry agent (single file, Python 3 stdlib only).

Runs next to sing-box on the proxy server. Polls the sing-box Clash API
(/connections) and, when configured, the V2Ray stats gRPC service
(per-user counters), converts cumulative counters to per-connection
deltas, and reports them to the AZARAKHSH panel
(POST /api/telemetry/ingest, see docs/TELEMETRY.md). Executes the
panel's disconnect list via Clash API DELETE /connections/{id} and
acks only after verifying the connection is actually gone.

What stock sing-box actually exposes (verified against upstream docs /
source descriptions, 2026-12):

* Clash API /connections: per-connection id (uuid), cumulative
  upload/download, start time, metadata{network, type=
  "inboundType/inboundTag", sourceIP, sourcePort, destinationIP,
  destinationPort, host, processPath}. It does NOT expose the
  authenticated inbound user. Username mapping therefore needs one of:
    - a sing-box build/fork that emits metadata.user (supported here),
    - VIREON_INBOUND_USER_MAP (per-user / single-user inbound tags),
    - V2Ray stats per-user counters (accounting + online-by-traffic,
      but no per-connection IP/device and no per-connection kill).
  Unmapped connections are counted and logged, never guessed.
* V2Ray API: gRPC (h2c) StatsService, counters
  user>>>NAME>>>traffic>>>uplink|downlink. Only in builds compiled
  with -tags with_v2ray_api (not official release binaries), and only
  for users listed in experimental.v2ray_api.stats.users.
* MTProto (mtg) is a separate process: not covered. WireGuard
  endpoint flows in Clash API are unverified; treat as not covered
  until observed on a real server.

Delta safety (panel cannot deduplicate deltas):
  Reports go through a persisted outbox. Deltas are merged into the
  outbox and the state file is written BEFORE sending.
    - Connect-phase failure (refused/DNS/TLS): panel definitely did
      not apply anything -> keep outbox, back off, retry; new deltas
      keep merging in. Nothing lost, nothing duplicated.
    - HTTP 4xx (401 bad token, 400, ...): not applied -> keep, back
      off, log. Fix the config and the backlog is delivered.
    - Ambiguous failure (timeout/reset after connect, HTTP 5xx):
      the panel may already have applied the deltas. Resending could
      double-count, so those deltas are DROPPED (logged with byte
      counts), live-connection presence is re-reported next poll with
      fresh deltas. This follows docs/TELEMETRY.md: resend only when
      sure it was not applied.
  Acks are idempotent on the panel, so ack delivery is retried until
  confirmed.

Secrets (ingest token, Clash secret) are read from env or files and
are never logged.
"""

import argparse
import http.client
import ipaddress
import json
import logging
import os
import shutil
import signal
import subprocess
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field

VERSION = "1.0.0"
log = logging.getLogger("vireon-agent")

MAX_DELTA = 10 * 1024 * 1024 * 1024 * 1024  # panel per-report cap (10 TiB)
MAX_CONNECTIONS_PER_REPORT = 5000           # panel cap
ONLINE_WINDOW_SECONDS = 120                 # must match panel ONLINE_WINDOW_SECS
KNOWN_PROTOCOLS = {
    "vless", "vmess", "trojan", "shadowsocks", "wireguard", "mtproto", "sudoku",
    "tuic", "hysteria", "hysteria2", "socks", "http", "mixed",
    "anytls", "shadowtls", "naive", "direct",
}


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def _read_secret(env, name):
    """Secret from NAME_FILE (preferred) or NAME env var. Never logged."""
    path = env.get(name + "_FILE", "").strip()
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    return env.get(name, "").strip()


def _parse_map(raw, what):
    """Parse 'a=b,c=d' or a JSON object into a dict of str->str."""
    raw = (raw or "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError(f"{what}: JSON must be an object")
        return {str(k).strip(): str(v).strip() for k, v in data.items()}
    out = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError(f"{what}: expected key=value pairs, got {part!r}")
        key, value = part.split("=", 1)
        out[key.strip()] = value.strip()
    return out


@dataclass
class Config:
    panel_url: str
    ingest_token: str
    clash_url: str = "http://127.0.0.1:9090"   # "" disables Clash polling
    clash_secret: str = ""
    v2ray_stats_addr: str = ""                  # "host:port", "" disables
    sudoku_url: str = ""                        # sidecar controller, "" disables
    sudoku_secret: str = ""
    traffic_source: str = "auto"                # auto | clash | v2ray
    poll_seconds: float = 20.0
    http_timeout: float = 10.0
    state_file: str = "/var/lib/vireon-agent/state.json"  # "" = memory only
    inbound_user_map: dict = field(default_factory=dict)
    username_map: dict = field(default_factory=dict)
    max_backoff_seconds: float = 300.0
    max_outbox_entries: int = 20000
    panel_tls_insecure: bool = False
    speed_police: bool = True        # token-bucket policing via Clash close
    tc_interface: str = ""           # e.g. wg0; "" disables tc shaping
    tc_user_ips: dict = field(default_factory=dict)  # username -> peer IP
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        cfg = cls(
            panel_url=env.get("VIREON_PANEL_URL", "").strip().rstrip("/"),
            ingest_token=_read_secret(env, "VIREON_INGEST_TOKEN"),
            clash_url=env.get("VIREON_CLASH_URL", "http://127.0.0.1:9090").strip().rstrip("/"),
            clash_secret=_read_secret(env, "VIREON_CLASH_SECRET"),
            v2ray_stats_addr=env.get("VIREON_V2RAY_STATS_ADDR", "").strip(),
            sudoku_url=env.get("VIREON_SUDOKU_URL", "").strip().rstrip("/"),
            sudoku_secret=_read_secret(env, "VIREON_SUDOKU_SECRET"),
            traffic_source=env.get("VIREON_TRAFFIC_SOURCE", "auto").strip().lower(),
            poll_seconds=float(env.get("VIREON_POLL_SECONDS", "20")),
            http_timeout=float(env.get("VIREON_HTTP_TIMEOUT", "10")),
            state_file=env.get("VIREON_STATE_FILE",
                               "/var/lib/vireon-agent/state.json").strip(),
            inbound_user_map=_parse_map(env.get("VIREON_INBOUND_USER_MAP", ""),
                                        "VIREON_INBOUND_USER_MAP"),
            username_map=_parse_map(env.get("VIREON_USERNAME_MAP", ""),
                                    "VIREON_USERNAME_MAP"),
            max_backoff_seconds=float(env.get("VIREON_MAX_BACKOFF_SECONDS", "300")),
            max_outbox_entries=int(env.get("VIREON_MAX_OUTBOX_ENTRIES", "20000")),
            panel_tls_insecure=env.get("VIREON_PANEL_TLS_INSECURE", "").strip() in ("1", "true", "yes"),
            speed_police=env.get("VIREON_SPEED_POLICE", "1").strip() not in ("0", "false", "no"),
            tc_interface=env.get("VIREON_TC_INTERFACE", "").strip(),
            tc_user_ips=_parse_map(env.get("VIREON_TC_USER_IPS", ""),
                                   "VIREON_TC_USER_IPS"),
            log_level=env.get("VIREON_LOG_LEVEL", "INFO").strip().upper(),
        )
        cfg.validate()
        return cfg

    def validate(self):
        if not self.panel_url:
            raise ValueError("VIREON_PANEL_URL is required (e.g. http://127.0.0.1:8080)")
        parsed = urllib.parse.urlsplit(self.panel_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("VIREON_PANEL_URL must be an http(s) URL")
        if not self.ingest_token:
            raise ValueError("VIREON_INGEST_TOKEN or VIREON_INGEST_TOKEN_FILE is required")
        if self.clash_url:
            parsed = urllib.parse.urlsplit(self.clash_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("VIREON_CLASH_URL must be an http(s) URL or empty to disable")
        if self.traffic_source not in ("auto", "clash", "v2ray"):
            raise ValueError("VIREON_TRAFFIC_SOURCE must be auto, clash or v2ray")
        if self.traffic_source == "v2ray" and not self.v2ray_stats_addr:
            raise ValueError("VIREON_TRAFFIC_SOURCE=v2ray needs VIREON_V2RAY_STATS_ADDR")
        if self.sudoku_url:
            parsed = urllib.parse.urlsplit(self.sudoku_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("VIREON_SUDOKU_URL must be an http(s) URL or empty to disable")
        if not self.clash_url and not self.v2ray_stats_addr and not self.sudoku_url:
            raise ValueError("nothing to poll: set VIREON_CLASH_URL, VIREON_V2RAY_STATS_ADDR and/or VIREON_SUDOKU_URL")
        self.poll_seconds = min(max(self.poll_seconds, 2.0), 600.0)
        self.http_timeout = min(max(self.http_timeout, 1.0), 120.0)
        self.max_backoff_seconds = min(max(self.max_backoff_seconds, 5.0), 3600.0)

    def redacted(self):
        return {
            "panel_url": _redact_url(self.panel_url),
            "ingest_token": "<set>" if self.ingest_token else "<missing>",
            "clash_url": _redact_url(self.clash_url) if self.clash_url else "<disabled>",
            "clash_secret": "<set>" if self.clash_secret else "<none>",
            "v2ray_stats_addr": self.v2ray_stats_addr or "<disabled>",
            "sudoku_url": _redact_url(self.sudoku_url) if self.sudoku_url else "<disabled>",
            "sudoku_secret": "<set>" if self.sudoku_secret else "<none>",
            "traffic_source": self.traffic_source,
            "poll_seconds": self.poll_seconds,
            "state_file": self.state_file or "<memory only>",
            "inbound_user_map_entries": len(self.inbound_user_map),
            "username_map_entries": len(self.username_map),
            "speed_police": self.speed_police,
            "tc_interface": self.tc_interface or "<disabled>",
            "tc_user_ips_entries": len(self.tc_user_ips),
        }


def _redact_url(url):
    if not url:
        return url
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urllib.parse.urlunsplit((parts.scheme, host, parts.path, "", ""))


# --------------------------------------------------------------------------
# HTTP with failure-phase distinction (connect vs ambiguous)
# --------------------------------------------------------------------------

class ConnectFailed(Exception):
    """Request definitely never reached the server (safe to retry)."""


class AmbiguousFailure(Exception):
    """Request may have been applied; response unknown (do not resend deltas)."""


def http_request(method, url, headers=None, body=None, timeout=10.0,
                 tls_insecure=False):
    """Return (status, headers_dict, body_bytes).

    Raises ConnectFailed if the connection could not be established
    (nothing was sent), AmbiguousFailure for failures after connect.
    Redirects are not followed (would risk leaking the ingest token).
    """
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        if tls_insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.connect()
    except Exception as exc:  # refused / DNS / TLS handshake: nothing sent
        raise ConnectFailed(f"{type(exc).__name__}: {exc}") from exc
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    except Exception as exc:
        raise AmbiguousFailure(f"{type(exc).__name__}: {exc}") from exc
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Clash API (sing-box experimental.clash_api)
# --------------------------------------------------------------------------

def parse_start_time(value):
    """Clash 'start' is RFC3339; tolerate epoch seconds/millis too."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return int(v / 1000) if v > 1e12 else int(v)
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(float(text))
    except ValueError:
        pass
    # 2026-12-20T15:04:05.123456789+03:30 / ...Z
    iso = text.replace("Z", "+00:00")
    # Python fromisoformat handles up to 6 fractional digits.
    if "." in iso:
        head, tail = iso.split(".", 1)
        frac = ""
        rest = ""
        for i, ch in enumerate(tail):
            if ch.isdigit():
                frac += ch
            else:
                rest = tail[i:]
                break
        iso = head + "." + frac[:6].ljust(6, "0") + rest
    try:
        from datetime import datetime
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            from datetime import timezone
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except ValueError:
        return None


def _valid_ip(text):
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except (ValueError, AttributeError):
        return ""


def normalize_clash_connection(raw):
    """Normalize one Clash /connections entry, or None if unusable.

    Stock sing-box metadata has no user field; forks may add
    metadata.user / authUser. metadata.process/processPath describe a
    local process (client mode) and are deliberately ignored.
    """
    if not isinstance(raw, dict):
        return None
    conn_id = str(raw.get("id") or "").strip()
    if not conn_id:
        return None
    meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}

    type_field = str(meta.get("type") or "").strip()
    inbound_type, _, inbound_tag = type_field.partition("/")
    inbound_tag = (str(meta.get("inboundTag") or meta.get("inbound") or "").strip()
                   or inbound_tag.strip())
    if not inbound_type or "/" not in type_field:
        inbound_type = str(meta.get("inboundType") or inbound_type).strip()
    protocol = inbound_type.strip().lower()
    if protocol not in KNOWN_PROTOCOLS:
        protocol = ""

    user = ""
    for key in ("user", "authUser", "inboundUser", "userName", "username"):
        candidate = meta.get(key) or raw.get(key)
        if isinstance(candidate, str) and candidate.strip():
            user = candidate.strip()
            break

    def _counter(key):
        try:
            return max(0, int(raw.get(key) or 0))
        except (TypeError, ValueError):
            return 0

    return {
        "clash_id": conn_id,
        "user": user,
        "inbound_tag": inbound_tag,
        "protocol": protocol,
        "ip": _valid_ip(meta.get("sourceIP") or ""),
        "upload_total": _counter("upload"),
        "download_total": _counter("download"),
        "started_at": parse_start_time(raw.get("start")),
    }


class ClashClient:
    def __init__(self, base_url, secret="", timeout=10.0):
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.timeout = timeout

    def _headers(self):
        headers = {"Accept": "application/json", "User-Agent": f"vireon-agent/{VERSION}"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        return headers

    def get_connections(self):
        status, _h, data = http_request(
            "GET", self.base_url + "/connections",
            headers=self._headers(), timeout=self.timeout)
        if status != 200:
            raise AmbiguousFailure(f"clash GET /connections -> HTTP {status}")
        payload = json.loads(data.decode("utf-8", "replace"))
        conns = payload.get("connections") if isinstance(payload, dict) else None
        if conns is None:
            conns = []
        if not isinstance(conns, list):
            raise AmbiguousFailure("clash /connections: 'connections' is not a list")
        out = []
        for raw in conns:
            norm = normalize_clash_connection(raw)
            if norm is not None:
                out.append(norm)
        return out

    def close_connection(self, clash_id):
        """DELETE /connections/{id}; returns HTTP status."""
        quoted = urllib.parse.quote(clash_id, safe="")
        status, _h, _data = http_request(
            "DELETE", f"{self.base_url}/connections/{quoted}",
            headers=self._headers(), timeout=self.timeout)
        return status


class SudokuClient:
    """Official SUDOKU-ASCII/sudoku external controller (doc/api.en.md).

    GET /users with a Bearer secret returns a snapshot
    {count, active, up, down, users:[{name, blocked, exceeded, conns,
    up, down, upTotal, downTotal, used, limit}]}. upTotal/downTotal
    are cumulative wire bytes since sidecar start (Sudoku overhead
    included), so panel volume counts wire bytes for this protocol.
    """

    def __init__(self, base_url, secret="", timeout=10.0):
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.timeout = timeout

    def get_users(self):
        headers = {"Accept": "application/json",
                   "User-Agent": f"vireon-agent/{VERSION}"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        status, _h, data = http_request(
            "GET", self.base_url + "/users",
            headers=headers, timeout=self.timeout)
        if status != 200:
            raise AmbiguousFailure(f"sudoku GET /users -> HTTP {status}")
        payload = json.loads(data.decode("utf-8", "replace"))
        users = payload.get("users") if isinstance(payload, dict) else None
        if not isinstance(users, list):
            raise AmbiguousFailure("sudoku /users: 'users' is not a list")
        out = []
        for raw in users:
            if not isinstance(raw, dict):
                continue
            name = str(raw.get("name") or "").strip()
            if not name:
                continue
            def _int(key):
                try:
                    return max(0, int(raw.get(key) or 0))
                except (TypeError, ValueError):
                    return 0
            out.append({"name": name, "conns": _int("conns"),
                        "up_total": _int("upTotal"),
                        "down_total": _int("downTotal")})
        return out


# --------------------------------------------------------------------------
# Counter deltas
# --------------------------------------------------------------------------

def counter_delta(current, previous):
    """Delta for a cumulative counter; reset (core restart / id reuse)
    counts bytes since the reset, never negative. Returns (delta, reset)."""
    current = max(0, int(current))
    previous = max(0, int(previous))
    if current >= previous:
        return current - previous, False
    return current, True


def parse_user_stat_name(name):
    """'user>>>alice>>>traffic>>>uplink' -> ('alice', 'uplink') or None."""
    parts = str(name).split(">>>")
    if len(parts) < 4 or parts[0] != "user" or parts[-2] != "traffic":
        return None
    direction = parts[-1]
    if direction not in ("uplink", "downlink"):
        return None
    username = ">>>".join(parts[1:-2]).strip()
    if not username:
        return None
    return username, direction


# --------------------------------------------------------------------------
# Persistent state (counters + outbox + pending acks/disconnects)
# --------------------------------------------------------------------------

class State:
    def __init__(self, path):
        self.path = path
        self.data = {
            "version": 1,
            "last_snapshot_at": None,
            "conns": {},               # clash_id -> tracked connection
            "v2ray": {},               # username -> {upload, download, first_seen}
            "sudoku": {},              # username -> {upload, download, first_seen}
            "outbox": {},              # external_id -> panel payload entry
            # Frozen ingest reports [{report_id, connections,
            # enforcement}] not yet confirmed by the panel. Retried
            # verbatim (same report_id + payload) so the panel can
            # deduplicate instead of double-counting deltas.
            "pending_reports": [],
            "pending_acks": [],        # external_ids confirmed closed, ack unsent
            "pending_failed_acks": {}, # external_id -> error (disconnect failed)
            "pending_disconnects": {}, # external_id -> clash_id (DELETE issued)
            "known_external": {},      # external_id -> clash_id (seen/reported)
            "last_rejected": [],
            "rejected_mapped": [],  # mapped names panel rejected; retry raw
            "speed_limits": {},        # username -> {up_kbps, down_kbps}
            "speed_buckets": {},       # username -> {up:{tokens,at}, down:{...}}
            "tc_signature": "",        # last successfully applied tc config
            "clash_user_field_seen": False,
        }
        if path:
            self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                for key in self.data:
                    if key in loaded:
                        self.data[key] = loaded[key]
            log.info("state loaded from %s (outbox=%d, tracked=%d)",
                     self.path, len(self.data["outbox"]), len(self.data["conns"]))
        except FileNotFoundError:
            log.info("no state file at %s yet; starting fresh", self.path)
        except Exception as exc:
            # Fresh start is safe against duplicates: first sight of a
            # connection baselines at delta 0. Pending outbox is lost.
            log.error("state file %s unreadable (%s); starting fresh, "
                      "pending deltas in it are lost", self.path, exc)

    def save(self):
        if not self.path:
            return
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)


# --------------------------------------------------------------------------
# Minimal HTTP/2 + HPACK + protobuf client for V2Ray stats (gRPC h2c)
#
# sing-box's V2Ray API is a gRPC service; there is no HTTP/JSON form.
# This implements just enough of RFC 7540/7541 to call the unary
# StatsService.QueryStats method with the stdlib. HPACK Huffman
# decoding covers printable ASCII (RFC 7541 Appendix B) — header names
# and the values we read (grpc-status) are ASCII; a value containing
# other symbols decodes to None instead of failing the whole call.
# --------------------------------------------------------------------------

# (code, bit_length) per printable ASCII symbol, RFC 7541 Appendix B.
_HUFFMAN_ASCII = {
    32: (0x14, 6), 33: (0x3F8, 10), 34: (0x3F9, 10), 35: (0xFFA, 12),
    36: (0x1FF9, 13), 37: (0x15, 6), 38: (0xF8, 8), 39: (0x7FA, 11),
    40: (0x3FA, 10), 41: (0x3FB, 10), 42: (0xF9, 8), 43: (0x7FB, 11),
    44: (0xFA, 8), 45: (0x16, 6), 46: (0x17, 6), 47: (0x18, 6),
    48: (0x0, 5), 49: (0x1, 5), 50: (0x2, 5), 51: (0x19, 6),
    52: (0x1A, 6), 53: (0x1B, 6), 54: (0x1C, 6), 55: (0x1D, 6),
    56: (0x1E, 6), 57: (0x1F, 6), 58: (0x5C, 7), 59: (0xFB, 8),
    60: (0x7FFC, 15), 61: (0x20, 6), 62: (0xFFB, 12), 63: (0x3FC, 10),
    64: (0x1FFA, 13), 65: (0x21, 6), 66: (0x5D, 7), 67: (0x5E, 7),
    68: (0x5F, 7), 69: (0x60, 7), 70: (0x61, 7), 71: (0x62, 7),
    72: (0x63, 7), 73: (0x64, 7), 74: (0x65, 7), 75: (0x66, 7),
    76: (0x67, 7), 77: (0x68, 7), 78: (0x69, 7), 79: (0x6A, 7),
    80: (0x6B, 7), 81: (0x6C, 7), 82: (0x6D, 7), 83: (0x6E, 7),
    84: (0x6F, 7), 85: (0x70, 7), 86: (0x71, 7), 87: (0x72, 7),
    88: (0xFC, 8), 89: (0x73, 7), 90: (0xFD, 8), 91: (0x1FFB, 13),
    92: (0x7FFF0, 19), 93: (0x1FFC, 13), 94: (0x3FFC, 14),
    95: (0x22, 6), 96: (0x7FFD, 15), 97: (0x3, 5), 98: (0x23, 6),
    99: (0x4, 5), 100: (0x24, 6), 101: (0x5, 5), 102: (0x25, 6),
    103: (0x26, 6), 104: (0x27, 6), 105: (0x6, 5), 106: (0x74, 7),
    107: (0x75, 7), 108: (0x28, 6), 109: (0x29, 6), 110: (0x2A, 6),
    111: (0x7, 5), 112: (0x2B, 6), 113: (0x76, 7), 114: (0x2C, 6),
    115: (0x8, 5), 116: (0x9, 5), 117: (0x2D, 6), 118: (0x77, 7),
    119: (0x78, 7), 120: (0x79, 7), 121: (0x7A, 7), 122: (0x7B, 7),
    123: (0x7FFE, 15), 124: (0x7FC, 11), 125: (0x3FFD, 14),
    126: (0x1FFD, 13),
}
_HUFFMAN_DECODE = {(code, length): sym for sym, (code, length) in _HUFFMAN_ASCII.items()}


def huffman_decode(data):
    """Decode an HPACK Huffman string; None if it uses symbols outside
    printable ASCII (padding bits are all-ones per RFC 7541)."""
    out = bytearray()
    code = 0
    length = 0
    for byte in data:
        for shift in range(7, -1, -1):
            code = (code << 1) | ((byte >> shift) & 1)
            length += 1
            sym = _HUFFMAN_DECODE.get((code, length))
            if sym is not None:
                out.append(sym)
                code = 0
                length = 0
            elif length > 30:
                return None
    if length:
        # Remaining bits must be EOS-prefix padding (all ones, <8 bits),
        # unless they are a truncated code we cannot decode.
        if length >= 8 or code != (1 << length) - 1:
            return None
    return bytes(out)


def huffman_encode(data):
    """Encode bytes with the ASCII Huffman table (used by tests)."""
    bits = 0
    nbits = 0
    out = bytearray()
    for byte in data:
        code, length = _HUFFMAN_ASCII[byte]
        bits = (bits << length) | code
        nbits += length
        while nbits >= 8:
            nbits -= 8
            out.append((bits >> nbits) & 0xFF)
    if nbits:
        out.append(((bits << (8 - nbits)) | ((1 << (8 - nbits)) - 1)) & 0xFF)
    return bytes(out)


_HPACK_STATIC = [
    (":authority", ""), (":method", "GET"), (":method", "POST"),
    (":path", "/"), (":path", "/index.html"), (":scheme", "http"),
    (":scheme", "https"), (":status", "200"), (":status", "204"),
    (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
    ("accept-ranges", ""), ("accept", ""),
    ("access-control-allow-origin", ""), ("age", ""), ("allow", ""),
    ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""),
    ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""),
    ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""),
    ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
    ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""),
    ("last-modified", ""), ("link", ""), ("location", ""),
    ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""),
    ("refresh", ""), ("retry-after", ""), ("server", ""),
    ("set-cookie", ""), ("strict-transport-security", ""),
    ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""),
    ("via", ""), ("www-authenticate", ""),
]


class HpackDecoder:
    def __init__(self, max_table_size=4096):
        self.dynamic = []          # newest first: [(name, value), ...]
        self.dynamic_size = 0
        self.max_table_size = max_table_size

    def _entry(self, index):
        if index <= 0:
            raise ValueError("hpack index 0")
        if index <= len(_HPACK_STATIC):
            return _HPACK_STATIC[index - 1]
        dyn_index = index - len(_HPACK_STATIC) - 1
        if dyn_index < len(self.dynamic):
            return self.dynamic[dyn_index]
        raise ValueError(f"hpack index {index} out of range")

    def _evict(self):
        while self.dynamic and self.dynamic_size > self.max_table_size:
            name, value = self.dynamic.pop()
            self.dynamic_size -= len(name or "") + len(value or "") + 32

    def _insert(self, name, value):
        size = len(name or "") + len(value or "") + 32
        self.dynamic.insert(0, (name, value))
        self.dynamic_size += size
        self._evict()

    @staticmethod
    def _read_int(data, pos, prefix_bits):
        mask = (1 << prefix_bits) - 1
        value = data[pos] & mask
        pos += 1
        if value < mask:
            return value, pos
        shift = 0
        while True:
            if pos >= len(data) or shift > 56:
                raise ValueError("hpack integer overflow/truncated")
            byte = data[pos]
            pos += 1
            value += (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value, pos

    @staticmethod
    def _read_string(data, pos):
        if pos >= len(data):
            raise ValueError("hpack string truncated")
        huffman = bool(data[pos] & 0x80)
        length, pos = HpackDecoder._read_int(data, pos, 7)
        raw = data[pos:pos + length]
        if len(raw) != length:
            raise ValueError("hpack string truncated")
        pos += length
        if huffman:
            decoded = huffman_decode(raw)
            return (decoded.decode("ascii", "replace") if decoded is not None else None), pos
        return raw.decode("utf-8", "replace"), pos

    def decode(self, data):
        headers = []
        pos = 0
        while pos < len(data):
            byte = data[pos]
            if byte & 0x80:  # indexed
                index, pos = self._read_int(data, pos, 7)
                headers.append(self._entry(index))
            elif byte & 0xC0 == 0x40:  # literal, incremental indexing
                index, pos = self._read_int(data, pos, 6)
                name = self._entry(index)[0] if index else None
                if name is None:
                    name, pos = self._read_string(data, pos)
                value, pos = self._read_string(data, pos)
                headers.append((name, value))
                self._insert(name, value)
            elif byte & 0xE0 == 0x20:  # dynamic table size update
                self.max_table_size, pos = self._read_int(data, pos, 5)
                self._evict()
            else:  # literal without / never indexing (prefix 0000 / 0001)
                index, pos = self._read_int(data, pos, 4)
                name = self._entry(index)[0] if index else None
                if name is None:
                    name, pos = self._read_string(data, pos)
                value, pos = self._read_string(data, pos)
                headers.append((name, value))
        return headers


def _hpack_literal(name, value):
    """Literal header field without indexing, raw (non-Huffman) strings."""
    def encode_string(text):
        raw = text.encode("ascii")
        if len(raw) < 127:
            return bytes([len(raw)]) + raw
        out = bytearray([0x7F])
        rest = len(raw) - 127
        while rest >= 128:
            out.append((rest & 0x7F) | 0x80)
            rest >>= 7
        out.append(rest)
        return bytes(out) + raw
    return b"\x00" + encode_string(name) + encode_string(value)


# --- protobuf (just QueryStats) ---

def _pb_varint(value):
    out = bytearray()
    value &= (1 << 64) - 1
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_read_varint(data, pos):
    result = 0
    shift = 0
    while True:
        if pos >= len(data) or shift > 70:
            raise ValueError("protobuf varint truncated/overflow")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return result, pos


def encode_query_stats_request(pattern):
    raw = pattern.encode("utf-8")
    return b"\x0a" + _pb_varint(len(raw)) + raw  # field 1, reset=false omitted


def decode_query_stats_response(data):
    """QueryStatsResponse{repeated Stat stat=1}; Stat{name=1, value=2}."""
    stats = {}
    pos = 0
    while pos < len(data):
        tag, pos = _pb_read_varint(data, pos)
        field_no, wire = tag >> 3, tag & 7
        if wire == 2:
            length, pos = _pb_read_varint(data, pos)
            chunk = data[pos:pos + length]
            if len(chunk) != length:
                raise ValueError("protobuf field truncated")
            pos += length
            if field_no == 1:
                name, value = _decode_stat(chunk)
                if name:
                    stats[name] = value
        elif wire == 0:
            _v, pos = _pb_read_varint(data, pos)
        elif wire == 5:
            pos += 4
        elif wire == 1:
            pos += 8
        else:
            raise ValueError(f"protobuf wire type {wire}")
    return stats


def _decode_stat(data):
    name, value, pos = "", 0, 0
    while pos < len(data):
        tag, pos = _pb_read_varint(data, pos)
        field_no, wire = tag >> 3, tag & 7
        if wire == 2:
            length, pos = _pb_read_varint(data, pos)
            chunk = data[pos:pos + length]
            pos += length
            if field_no == 1:
                name = chunk.decode("utf-8", "replace")
        elif wire == 0:
            raw, pos = _pb_read_varint(data, pos)
            if field_no == 2:
                value = raw - (1 << 64) if raw >= (1 << 63) else raw
        elif wire == 5:
            pos += 4
        elif wire == 1:
            pos += 8
        else:
            raise ValueError(f"protobuf wire type {wire}")
    return name, value


# --- HTTP/2 framing ---

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_F_DATA, _F_HEADERS, _F_SETTINGS, _F_PING = 0x0, 0x1, 0x4, 0x6
_F_GOAWAY, _F_WINDOW, _F_CONTINUATION, _F_RST = 0x7, 0x8, 0x9, 0x3
_FLAG_END_STREAM, _FLAG_ACK, _FLAG_END_HEADERS = 0x1, 0x1, 0x4
_FLAG_PADDED, _FLAG_PRIORITY = 0x8, 0x20


def _h2_frame(frame_type, flags, stream_id, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes([frame_type, flags])
            + (stream_id & 0x7FFFFFFF).to_bytes(4, "big") + payload)


def _parse_host_port(addr):
    addr = addr.strip()
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        port = int(rest.lstrip(":"))
        return host, port
    host, sep, port = addr.rpartition(":")
    if not sep:
        raise ValueError(f"address {addr!r} must be host:port")
    return host, int(port)


def v2ray_query_stats(addr, timeout=10.0, pattern="user>>>"):
    """Call StatsService.QueryStats over h2c; return {counter_name: value}.

    Service name is the V2Ray-compatible one sing-box registers:
    v2ray.core.app.stats.command.StatsService
    """
    host, port = _parse_host_port(addr)
    deadline = time.monotonic() + timeout
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        # SETTINGS: header table 0 (no dynamic table needed), large
        # initial window so big user lists are not flow-control stalled.
        settings = struct.pack(">HI", 0x1, 0) + struct.pack(">HI", 0x3, 16 * 1024 * 1024)
        header_block = b"".join([
            b"\x83",  # :method POST (indexed)
            b"\x86",  # :scheme http (indexed)
            _hpack_literal(":path",
                           "/v2ray.core.app.stats.command.StatsService/QueryStats"),
            _hpack_literal(":authority", addr),
            _hpack_literal("content-type", "application/grpc"),
            _hpack_literal("te", "trailers"),
            _hpack_literal("user-agent", f"vireon-agent/{VERSION}"),
        ])
        message = encode_query_stats_request(pattern)
        grpc_payload = b"\x00" + len(message).to_bytes(4, "big") + message
        sock.sendall(
            _H2_PREFACE
            + _h2_frame(_F_SETTINGS, 0, 0, settings)
            + _h2_frame(_F_WINDOW, 0, 0, struct.pack(">I", 16 * 1024 * 1024))
            + _h2_frame(_F_HEADERS, _FLAG_END_HEADERS, 1, header_block)
            + _h2_frame(_F_DATA, _FLAG_END_STREAM, 1, grpc_payload))

        decoder = HpackDecoder()
        headers = {}
        data = bytearray()
        header_block_parts = []
        awaiting_continuation = False
        buf = b""
        while True:
            if time.monotonic() > deadline:
                raise AmbiguousFailure("v2ray stats: timed out")
            while len(buf) < 9:
                chunk = sock.recv(65536)
                if not chunk:
                    raise AmbiguousFailure("v2ray stats: connection closed early")
                buf += chunk
            length = int.from_bytes(buf[0:3], "big")
            frame_type, flags = buf[3], buf[4]
            stream_id = int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
            while len(buf) < 9 + length:
                chunk = sock.recv(65536)
                if not chunk:
                    raise AmbiguousFailure("v2ray stats: connection closed early")
                buf += chunk
            payload, buf = buf[9:9 + length], buf[9 + length:]

            if frame_type == _F_SETTINGS and not flags & _FLAG_ACK:
                sock.sendall(_h2_frame(_F_SETTINGS, _FLAG_ACK, 0))
                continue
            if frame_type == _F_PING and not flags & _FLAG_ACK:
                sock.sendall(_h2_frame(_F_PING, _FLAG_ACK, 0, payload[:8]))
                continue
            if frame_type == _F_GOAWAY:
                raise AmbiguousFailure("v2ray stats: server sent GOAWAY")
            if stream_id != 1:
                continue
            if frame_type == _F_RST:
                raise AmbiguousFailure("v2ray stats: stream reset by server")
            if frame_type in (_F_HEADERS, _F_CONTINUATION):
                block = payload
                if frame_type == _F_HEADERS:
                    if flags & _FLAG_PADDED:
                        pad = block[0]
                        block = block[1:len(block) - pad] if pad else block[1:]
                    if flags & _FLAG_PRIORITY:
                        block = block[5:]
                header_block_parts.append(block)
                awaiting_continuation = not flags & _FLAG_END_HEADERS
                if not awaiting_continuation:
                    for name, value in decoder.decode(b"".join(header_block_parts)):
                        if name:
                            headers[name.lower()] = value
                    header_block_parts = []
                if flags & _FLAG_END_STREAM:
                    break
            elif frame_type == _F_DATA:
                block = payload
                if flags & _FLAG_PADDED:
                    pad = block[0]
                    block = block[1:len(block) - pad] if pad else block[1:]
                data.extend(block)
                if flags & _FLAG_END_STREAM:
                    break
            elif frame_type == _F_WINDOW:
                continue

        status = headers.get("grpc-status")
        if status not in (None, "0"):
            message_text = (headers.get("grpc-message") or "")[:200]
            raise AmbiguousFailure(
                f"v2ray stats: grpc-status={status} {message_text}".strip())
        if headers.get(":status") not in (None, "200"):
            raise AmbiguousFailure(
                f"v2ray stats: HTTP status {headers.get(':status')}")
        # gRPC message framing: 1 compression byte + 4-byte length.
        stats = {}
        pos = 0
        while pos + 5 <= len(data):
            compressed = data[pos]
            msg_len = int.from_bytes(data[pos + 1:pos + 5], "big")
            message = bytes(data[pos + 5:pos + 5 + msg_len])
            if len(message) != msg_len:
                raise AmbiguousFailure("v2ray stats: truncated grpc message")
            if compressed:
                raise AmbiguousFailure("v2ray stats: compressed grpc message unsupported")
            stats.update(decode_query_stats_response(message))
            pos += 5 + msg_len
        return stats
    finally:
        sock.close()


# --------------------------------------------------------------------------
# Agent
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Per-user speed limits
#
# sing-box has NO native per-user rate limit (only Hysteria2 inbound
# up/down_mbps, removed from AZARAKHSH by the owner). Real enforcement
# here is therefore agent-side, in two honest modes:
#
# 1. "police" (default): a token bucket per user/direction fed by the
#    observed byte deltas (Clash per-connection or V2Ray stats). When
#    a user is over budget their live Clash connections are closed,
#    and new ones are closed while the bucket is in debt, so the
#    *average* rate is capped at the limit. This needs connections
#    mappable to a user (metadata.user build or per-user inbound
#    map). On shared inbounds with stock sing-box the agent cannot
#    tell whose connection is whose, so it reports those users as
#    unenforced instead of pretending. Smaller VIREON_POLL_SECONDS
#    (e.g. 5) tightens bursts; the bucket burst allowance is
#    max(128 KiB, 5s of rate).
# 2. "tc" (opt-in, kernel WireGuard/TUN only): HTB shaping per peer
#    IP on VIREON_TC_INTERFACE (egress = download to the peer,
#    ingress via ifb0 = upload). Needs root + iproute2. sing-box's
#    userspace WireGuard endpoint has no kernel interface, so tc
#    cannot shape it; nor can tc see inside WS/TLS proxy flows
#    behind nginx. Users not covered by tc fall back to police.
# --------------------------------------------------------------------------

SPEED_BURST_SECONDS = 5.0
SPEED_MIN_BURST_BYTES = 128 * 1024


def kbps_to_bytes_per_sec(kbps):
    return max(0, int(kbps)) * 1000 // 8


def bucket_consume(bucket, kbps, delta_bytes, now):
    """Advance one direction's token bucket. Returns (bucket, over).

    bucket: {"tokens": float, "at": epoch} or None (starts full).
    over=True when tokens went negative (user exceeded the limit
    including burst allowance); debt is kept so reconnecting does
    not reset the budget.
    """
    rate = kbps_to_bytes_per_sec(kbps)
    if rate <= 0:
        return bucket, False
    capacity = max(SPEED_MIN_BURST_BYTES, rate * SPEED_BURST_SECONDS)
    if bucket is None:
        tokens, at = capacity, now
    else:
        tokens, at = float(bucket.get("tokens", capacity)), float(bucket.get("at", now))
    tokens = min(capacity, tokens + rate * max(0.0, now - at))
    tokens -= max(0, int(delta_bytes))
    return {"tokens": tokens, "at": now}, tokens < 0


def build_tc_commands(interface, user_ips, limits):
    """Pure: tc HTB commands shaping per-peer-IP up/down (kbit/s).

    limits: {username: {"up_kbps": int, "down_kbps": int}}.
    Only users present in user_ips with a limit get classes.
    Download = egress on interface (dst peer IP); upload = ingress
    redirected to ifb0 (src peer IP). Returns list of argv lists.
    """
    cmds = [
        ["tc", "qdisc", "del", "dev", interface, "root"],
        ["tc", "qdisc", "add", "dev", interface, "root", "handle", "1:",
         "htb", "default", "999"],
        ["tc", "class", "add", "dev", interface, "parent", "1:",
         "classid", "1:999", "htb", "rate", "10gbit", "ceil", "10gbit"],
        ["ip", "link", "add", "ifb0", "type", "ifb"],
        ["ip", "link", "set", "dev", "ifb0", "up"],
        ["tc", "qdisc", "del", "dev", interface, "ingress"],
        ["tc", "qdisc", "add", "dev", interface, "handle", "ffff:", "ingress"],
        ["tc", "filter", "add", "dev", interface, "parent", "ffff:",
         "protocol", "ip", "u32", "match", "u32", "0", "0",
         "action", "mirred", "egress", "redirect", "dev", "ifb0"],
        ["tc", "qdisc", "del", "dev", "ifb0", "root"],
        ["tc", "qdisc", "add", "dev", "ifb0", "root", "handle", "1:",
         "htb", "default", "999"],
        ["tc", "class", "add", "dev", "ifb0", "parent", "1:",
         "classid", "1:999", "htb", "rate", "10gbit", "ceil", "10gbit"],
    ]
    classid = 10
    for username in sorted(limits):
        ip = user_ips.get(username, "")
        lim = limits[username] or {}
        down = int(lim.get("down_kbps") or 0)
        up = int(lim.get("up_kbps") or 0)
        if not ip or (down <= 0 and up <= 0):
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if down > 0:
            cmds += [
                ["tc", "class", "add", "dev", interface, "parent", "1:",
                 "classid", f"1:{classid}", "htb",
                 "rate", f"{down}kbit", "ceil", f"{down}kbit"],
                ["tc", "filter", "add", "dev", interface, "parent", "1:",
                 "protocol", "ip", "prio", "1", "u32",
                 "match", "ip", "dst", f"{ip}/32", "flowid", f"1:{classid}"],
            ]
        if up > 0:
            cmds += [
                ["tc", "class", "add", "dev", "ifb0", "parent", "1:",
                 "classid", f"1:{classid}", "htb",
                 "rate", f"{up}kbit", "ceil", f"{up}kbit"],
                ["tc", "filter", "add", "dev", "ifb0", "parent", "1:",
                 "protocol", "ip", "prio", "1", "u32",
                 "match", "ip", "src", f"{ip}/32", "flowid", f"1:{classid}"],
            ]
        classid += 1
    return cmds



class Agent:
    def __init__(self, config, clash_client=None, stats_fn=None,
                 tc_runner=None, sudoku_client=None):
        self.cfg = config
        self.state = State(config.state_file)
        self.clash = clash_client
        if self.clash is None and config.clash_url:
            self.clash = ClashClient(config.clash_url, config.clash_secret,
                                     config.http_timeout)
        self.sudoku = sudoku_client
        if self.sudoku is None and config.sudoku_url:
            self.sudoku = SudokuClient(config.sudoku_url,
                                       config.sudoku_secret,
                                       config.http_timeout)
        self.stats_fn = stats_fn or (
            lambda: v2ray_query_stats(config.v2ray_stats_addr,
                                      timeout=config.http_timeout))
        self.panel_backoff = 0.0        # current backoff seconds
        self.panel_next_try = 0.0       # epoch; panel sends skipped before
        self._stats_disconnect_warned = set()
        self._observed = {}   # username -> {up, down} bytes this cycle
        self._mapped_users = set()
        self._tc_runner = tc_runner or self._default_tc_runner
        self._tc_error = ""

    # -- mapping ------------------------------------------------------
    def resolve_username(self, raw):
        """Map a core username to the panel username.

        Stale VIREON_USERNAME_MAP entries are a real failure mode:
        stats names changed from core aliases (user6) to panel
        usernames (Arshia), so a leftover reverse/stale mapping sent
        a name the panel rejects and presence never appeared. If the
        panel has rejected the mapped name before, fall back to the
        raw core name (which the panel can resolve/canonicalize).
        """
        raw = (raw or "").strip()
        if not raw:
            return ""
        mapped = self.cfg.username_map.get(raw, raw).strip()
        if mapped != raw and mapped in self.state.data.get("rejected_mapped", []):
            return raw
        return mapped

    def map_username(self, conn):
        raw = conn.get("user") or ""
        if not raw and conn.get("inbound_tag"):
            raw = self.cfg.inbound_user_map.get(conn["inbound_tag"], "")
        return self.resolve_username(raw)

    # -- outbox -------------------------------------------------------
    def _merge_outbox(self, entry):
        outbox = self.state.data["outbox"]
        existing = outbox.get(entry["external_id"])
        if existing is None:
            outbox[entry["external_id"]] = entry
            return
        if existing["username"] != entry["username"]:
            # Same external id, different user: panel would reject the
            # reuse. Report under a suffixed id instead of losing it.
            entry = dict(entry)
            entry["external_id"] = f"{entry['external_id']}#{entry['username']}"[:128]
            self._merge_outbox(entry)
            return
        existing["upload_delta"] += entry["upload_delta"]
        existing["download_delta"] += entry["download_delta"]
        if entry.get("ip"):
            existing["ip"] = entry["ip"]
        if entry.get("protocol"):
            existing["protocol"] = entry["protocol"]
        if entry.get("started_at"):
            existing["started_at"] = min(
                existing.get("started_at") or entry["started_at"],
                entry["started_at"])
        existing["last_seen_at"] = max(existing.get("last_seen_at") or 0,
                                       entry.get("last_seen_at") or 0)
        existing["ended"] = bool(entry.get("ended"))

    def _cap_outbox(self):
        outbox = self.state.data["outbox"]
        excess = len(outbox) - self.cfg.max_outbox_entries
        if excess <= 0:
            return
        # Drop oldest ended entries first; live presence re-reports.
        ended = sorted((e for e in outbox.values() if e.get("ended")),
                       key=lambda e: e.get("last_seen_at") or 0)
        dropped_bytes = 0
        for entry in ended[:excess]:
            dropped_bytes += entry["upload_delta"] + entry["download_delta"]
            del outbox[entry["external_id"]]
        if dropped_bytes or ended:
            log.error("outbox cap %d exceeded: dropped %d ended entries "
                      "(%d bytes of deltas lost)",
                      self.cfg.max_outbox_entries,
                      min(excess, len(ended)), dropped_bytes)

    def _remember_external(self, external_id, clash_id):
        known = self.state.data["known_external"]
        known[external_id] = clash_id
        while len(known) > 10000:
            known.pop(next(iter(known)))

    # -- core polling -------------------------------------------------
    def _poll_clash(self, now, traffic_from_clash, summary):
        """Diff Clash snapshot into outbox. Returns set of live clash ids
        or None when the poll failed (state left untouched)."""
        try:
            conns = self.clash.get_connections()
        except Exception as exc:
            log.warning("clash poll failed (%s); keeping previous state, "
                        "not marking connections ended", exc)
            summary["clash_ok"] = False
            return None
        summary["clash_ok"] = True
        tracked = self.state.data["conns"]
        last_snapshot = self.state.data["last_snapshot_at"]
        live_ids = set()
        unmapped = 0
        for conn in conns:
            clash_id = conn["clash_id"]
            live_ids.add(clash_id)
            username = self.map_username(conn)
            prev = tracked.get(clash_id)
            if not username:
                unmapped += 1
            external_id = clash_id
            if prev and prev.get("username") and username \
                    and prev["username"] != username:
                external_id = f"{clash_id}#{username}"[:128]
            up_delta = down_delta = 0
            if username and prev is not None and not traffic_from_clash:
                # Accounting comes from V2Ray stats, but per-connection
                # deltas still feed the speed-limit buckets.
                obs_up, _ = counter_delta(conn["upload_total"], prev.get("upload", 0))
                obs_down, _ = counter_delta(conn["download_total"], prev.get("download", 0))
                self._observe(username, obs_up, obs_down)
            if username and traffic_from_clash:
                if prev is not None:
                    up_delta, reset_up = counter_delta(
                        conn["upload_total"], prev.get("upload", 0))
                    down_delta, reset_down = counter_delta(
                        conn["download_total"], prev.get("download", 0))
                    if reset_up or reset_down:
                        log.info("counter reset on connection %s (core "
                                 "restart?); counting bytes since reset",
                                 clash_id[:8])
                elif last_snapshot is not None and conn["started_at"] is not None \
                        and conn["started_at"] >= last_snapshot - 2:
                    # Started after our previous snapshot: its totals
                    # have never been reported.
                    up_delta = conn["upload_total"]
                    down_delta = conn["download_total"]
                # else: pre-existing connection first seen (agent start /
                # state loss / newly mapped): baseline only, delta 0,
                # so already-reported bytes are never duplicated.
            if username:
                self._mapped_users.add(username)
                if conn.get("user"):
                    self.state.data["clash_user_field_seen"] = True
                if traffic_from_clash:
                    self._observe(username, up_delta, down_delta)
                self._merge_outbox({
                    "external_id": external_id,
                    "username": username,
                    "ip": conn["ip"],
                    "protocol": conn["protocol"],
                    "started_at": conn["started_at"] or int(now),
                    "last_seen_at": int(now),
                    "upload_delta": up_delta,
                    "download_delta": down_delta,
                    "ended": False,
                })
                self._remember_external(external_id, clash_id)
            tracked[clash_id] = {
                "external_id": external_id,
                "username": username,
                "ip": conn["ip"],
                "protocol": conn["protocol"],
                "started_at": conn["started_at"] or (prev or {}).get("started_at") or int(now),
                "last_seen_at": int(now),
                "upload": conn["upload_total"],
                "download": conn["download_total"],
            }
        # Ended: tracked but no longer live. Final bytes between the
        # last poll and close are not exposed by Clash /connections
        # (snapshot lists live connections only) and are lost; the
        # ended entry carries delta 0.
        for clash_id in list(tracked):
            if clash_id in live_ids:
                continue
            prev = tracked.pop(clash_id)
            if prev.get("username"):
                self._merge_outbox({
                    "external_id": prev["external_id"],
                    "username": prev["username"],
                    "ip": prev.get("ip", ""),
                    "protocol": prev.get("protocol", ""),
                    "started_at": prev.get("started_at"),
                    "last_seen_at": prev.get("last_seen_at") or int(now),
                    "upload_delta": 0,
                    "download_delta": 0,
                    "ended": True,
                })
                summary["ended"] += 1
        self.state.data["last_snapshot_at"] = now
        summary["live"] = len(conns)
        summary["unmapped"] = unmapped
        if unmapped:
            log.warning("%d live connection(s) have no username mapping "
                        "(stock sing-box Clash API does not expose the "
                        "authenticated user); they are not reported. "
                        "Configure V2Ray stats or VIREON_INBOUND_USER_MAP.",
                        unmapped)
        return live_ids

    def _poll_v2ray(self, now, summary):
        """Per-user counter deltas -> synthetic stats:<username> entries.
        Returns True on success."""
        try:
            counters = self.stats_fn()
        except Exception as exc:
            log.warning("v2ray stats poll failed (%s); traffic deltas "
                        "deferred to next successful poll (counters are "
                        "cumulative, nothing lost)", exc)
            summary["v2ray_ok"] = False
            return False
        summary["v2ray_ok"] = True
        per_user = {}
        for name, value in counters.items():
            parsed = parse_user_stat_name(name)
            if parsed is None:
                continue
            username, direction = parsed
            username = self.resolve_username(username)
            if not username:
                continue
            slot = per_user.setdefault(username, {"uplink": None, "downlink": None})
            slot[direction] = max(0, int(value))
        tracked = self.state.data["v2ray"]
        for username, slot in per_user.items():
            prev = tracked.get(username)
            up_delta = down_delta = 0
            if prev is not None:
                if slot["uplink"] is not None:
                    up_delta, reset = counter_delta(slot["uplink"],
                                                    prev.get("upload", 0))
                    if reset:
                        log.info("v2ray counter reset for user %s (core "
                                 "restart?); counting bytes since reset",
                                 username)
                if slot["downlink"] is not None:
                    down_delta, _ = counter_delta(slot["downlink"],
                                                  prev.get("download", 0))
            # First sight baselines at delta 0: the counter may include
            # traffic from before the agent started.
            # Presence means "traffic within the panel window" —
            # honest for stats, which cannot see idle connections.
            # Report only on real delta, timestamped at that traffic,
            # then end once after the window. Never re-report idle
            # presence with last_seen=now: that kept pushing the
            # panel's 120s window forward, so users stayed "online"
            # for ~240s after disconnecting (always-online bug).
            if up_delta or down_delta:
                self._observe(username, up_delta, down_delta)
            last_active = (prev or {}).get("last_active_at")
            first_sight_active = prev is None and (
                (slot["uplink"] or 0) > 0 or (slot["downlink"] or 0) > 0)
            if up_delta or down_delta or first_sight_active:
                # First sight with a non-zero cumulative counter:
                # report presence (delta 0, no accounting) so a
                # sustained connection is online immediately instead
                # of after baseline + next poll + UI refresh. If it
                # was actually idle, the ended report after the
                # window corrects it.
                last_active = int(now)
            presence = last_active is not None and \
                now - last_active <= ONLINE_WINDOW_SECONDS
            was_present = bool((prev or {}).get("presence_reported"))
            if (up_delta or down_delta or first_sight_active) or (was_present and not presence):
                self._merge_outbox({
                    "external_id": f"stats:{username}"[:128],
                    "username": username,
                    "ip": "",
                    "protocol": "",
                    "started_at": (prev or {}).get("first_seen") or int(now),
                    "last_seen_at": int(last_active),
                    "upload_delta": up_delta,
                    "download_delta": down_delta,
                    "ended": not presence,
                })
            tracked[username] = {
                "upload": slot["uplink"] if slot["uplink"] is not None
                          else (prev or {}).get("upload", 0),
                "download": slot["downlink"] if slot["downlink"] is not None
                            else (prev or {}).get("download", 0),
                "first_seen": (prev or {}).get("first_seen") or int(now),
                "last_active_at": last_active,
                "presence_reported": presence,
            }
        summary["v2ray_users"] = len(per_user)
        return True

    def _poll_sudoku(self, now, summary):
        """Sudoku controller /users deltas -> sudoku:<username> entries.

        Same accounting rules as v2ray stats: first sight baselines at
        delta 0, counter reset counts bytes since reset, presence from
        live conns or recent traffic. Without VIREON_SUDOKU_URL this
        never runs and Sudoku traffic is honestly NOT counted.
        Returns True on success."""
        try:
            users = self.sudoku.get_users()
        except Exception as exc:
            log.warning("sudoku controller poll failed (%s); traffic "
                        "deltas deferred to next successful poll "
                        "(counters are cumulative, nothing lost)", exc)
            summary["sudoku_ok"] = False
            return False
        summary["sudoku_ok"] = True
        tracked = self.state.data.setdefault("sudoku", {})
        seen = set()
        for entry in users:
            username = self.resolve_username(entry["name"])
            if not username:
                continue
            seen.add(username)
            prev = tracked.get(username)
            up_delta = down_delta = 0
            if prev is not None:
                up_delta, reset = counter_delta(entry["up_total"],
                                                prev.get("upload", 0))
                if reset:
                    log.info("sudoku counter reset for user %s "
                             "(sidecar restart?); counting bytes "
                             "since reset", username)
                down_delta, _ = counter_delta(entry["down_total"],
                                              prev.get("download", 0))
            if up_delta or down_delta:
                self._observe(username, up_delta, down_delta)
            last_active = (prev or {}).get("last_active_at")
            first_sight_active = prev is None and (
                entry["conns"] > 0 or entry["up_total"] > 0
                or entry["down_total"] > 0)
            if up_delta or down_delta or entry["conns"] > 0 \
                    or first_sight_active:
                last_active = int(now)
            presence = entry["conns"] > 0 or (
                last_active is not None
                and now - last_active <= ONLINE_WINDOW_SECONDS)
            was_present = bool((prev or {}).get("presence_reported"))
            if (up_delta or down_delta or first_sight_active
                    or entry["conns"] > 0) or (was_present and not presence):
                self._merge_outbox({
                    "external_id": f"sudoku:{username}"[:128],
                    "username": username,
                    "ip": "",
                    "protocol": "sudoku",
                    "started_at": (prev or {}).get("first_seen") or int(now),
                    "last_seen_at": int(last_active or now),
                    "upload_delta": up_delta,
                    "download_delta": down_delta,
                    "ended": not presence,
                })
            tracked[username] = {
                "upload": entry["up_total"],
                "download": entry["down_total"],
                "first_seen": (prev or {}).get("first_seen") or int(now),
                "last_active_at": last_active,
                "presence_reported": presence,
            }
        # Users gone from the snapshot (revoked/disabled): end any
        # reported presence once; counters restart from baseline if
        # they ever return.
        for username in list(tracked):
            if username in seen:
                continue
            prev = tracked.pop(username)
            if prev.get("presence_reported"):
                self._merge_outbox({
                    "external_id": f"sudoku:{username}"[:128],
                    "username": username, "ip": "", "protocol": "sudoku",
                    "started_at": prev.get("first_seen") or int(now),
                    "last_seen_at": int(prev.get("last_active_at") or now),
                    "upload_delta": 0, "download_delta": 0,
                    "ended": True,
                })
        summary["sudoku_users"] = len(seen)
        return True

    # -- panel --------------------------------------------------------
    def _panel_post(self, path, payload):
        body = json.dumps(payload).encode("utf-8")
        return http_request(
            "POST", self.cfg.panel_url + path,
            headers={
                "Content-Type": "application/json",
                "x-vireon-ingest-token": self.cfg.ingest_token,
                "User-Agent": f"vireon-agent/{VERSION}",
            },
            body=body, timeout=self.cfg.http_timeout,
            tls_insecure=self.cfg.panel_tls_insecure)

    def _backoff(self, now):
        self.panel_backoff = min(
            self.cfg.max_backoff_seconds,
            max(5.0, self.panel_backoff * 2) if self.panel_backoff else 5.0)
        self.panel_next_try = now + self.panel_backoff
        log.warning("panel unreachable/rejecting; backing off %.0fs "
                    "(core polling and delta accumulation continue)",
                    self.panel_backoff)

    @staticmethod
    def _expand_chunk(entries):
        """Split entries whose delta exceeds the panel per-report cap
        into repeated entries (panel sums them)."""
        out = []
        for entry in entries:
            up, down = entry["upload_delta"], entry["download_delta"]
            while up > MAX_DELTA or down > MAX_DELTA:
                piece = dict(entry)
                piece["upload_delta"] = min(up, MAX_DELTA)
                piece["download_delta"] = min(down, MAX_DELTA)
                piece["ended"] = False
                out.append(piece)
                up -= piece["upload_delta"]
                down -= piece["download_delta"]
            tail = dict(entry)
            tail["upload_delta"], tail["download_delta"] = up, down
            out.append(tail)
        return out

    # -- speed-limit enforcement --------------------------------------
    def _observe(self, username, up_delta, down_delta):
        slot = self._observed.setdefault(username, {"up": 0, "down": 0})
        slot["up"] += max(0, int(up_delta))
        slot["down"] += max(0, int(down_delta))

    @staticmethod
    def _default_tc_runner(cmds):
        for argv in cmds:
            # "del"/"add ifb0" may legitimately fail when absent/existing.
            tolerant = argv[1:3] == ["qdisc", "del"] or argv[:3] == ["ip", "link", "add"]
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=10)
            if proc.returncode != 0 and not tolerant:
                raise RuntimeError(
                    f"{' '.join(argv[:4])}... failed: {proc.stderr.strip()[:200]}")

    def _apply_tc(self, limits, summary):
        """Returns set of usernames tc-shaped; empty when tc unavailable."""
        if not self.cfg.tc_interface:
            return set()
        covered = {u for u in limits if u in self.cfg.tc_user_ips}
        if not covered:
            return set()
        if not shutil.which("tc") or not shutil.which("ip"):
            self._tc_error = "tc/ip (iproute2) not found"
            return set()
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            self._tc_error = "tc shaping needs root"
            return set()
        cmds = build_tc_commands(self.cfg.tc_interface,
                                 self.cfg.tc_user_ips, limits)
        signature = json.dumps(cmds, sort_keys=True)
        if signature != self.state.data.get("tc_signature"):
            try:
                self._tc_runner(cmds)
            except Exception as exc:
                self._tc_error = str(exc)[:200]
                log.warning("tc shaping failed: %s", self._tc_error)
                return set()
            self.state.data["tc_signature"] = signature
            log.info("tc shaping applied on %s for %d user(s)",
                     self.cfg.tc_interface, len(covered))
        self._tc_error = ""
        summary["tc_users"] = len(covered)
        return covered

    def _enforce_speed(self, now, summary):
        """Token-bucket policing + enforcement report for the panel."""
        limits = self.state.data.get("speed_limits") or {}
        buckets = self.state.data.setdefault("speed_buckets", {})
        over_users = set()
        for username, lim in limits.items():
            obs = self._observed.get(username, {"up": 0, "down": 0})
            user_buckets = buckets.setdefault(username, {})
            for direction, kbps_key, obs_key in (
                    ("up", "up_kbps", "up"), ("down", "down_kbps", "down")):
                kbps = int((lim or {}).get(kbps_key) or 0)
                if kbps <= 0:
                    user_buckets.pop(direction, None)
                    continue
                bucket, over = bucket_consume(
                    user_buckets.get(direction), kbps, obs[obs_key], now)
                user_buckets[direction] = bucket
                if over:
                    over_users.add(username)
        # Drop buckets for users whose limit was removed.
        for username in list(buckets):
            if username not in limits:
                del buckets[username]
        tc_users = self._apply_tc(limits, summary)
        # Who can we actually enforce? tc-covered users, plus police
        # when connections are mappable to the user.
        mappable = set(self.cfg.inbound_user_map.values())
        if self.state.data.get("clash_user_field_seen"):
            mappable |= set(limits)
        mappable |= self._mapped_users
        enforced, unenforced = [], []
        for username in sorted(limits):
            if username in tc_users:
                enforced.append(username)
            elif self.cfg.speed_police and self.clash is not None \
                    and username in mappable:
                enforced.append(username)
            else:
                unenforced.append(username)
        closed = 0
        if self.cfg.speed_police and self.clash is not None and over_users:
            for clash_id, tracked in list(self.state.data["conns"].items()):
                username = tracked.get("username") or ""
                if username in over_users and username not in tc_users:
                    try:
                        self.clash.close_connection(clash_id)
                        closed += 1
                    except Exception as exc:
                        log.warning("speed police: closing connection "
                                    "of %s failed (%s)", username, exc)
            if closed:
                log.info("speed police: closed %d connection(s) of "
                         "over-limit user(s) %s", closed,
                         ", ".join(sorted(over_users)))
        summary["speed_over_users"] = len(over_users)
        summary["speed_closed"] = closed
        summary["speed_enforced"] = len(enforced)
        summary["speed_unenforced"] = len(unenforced)
        if unenforced:
            log.warning("speed limit NOT enforced for %s: connections "
                        "cannot be mapped to these users (shared inbound, "
                        "stock sing-box) and no tc shaping covers them",
                        ", ".join(unenforced))
        mode = "tc+police" if tc_users and enforced else \
            "tc" if tc_users else "police" if enforced else "none"
        detail = self._tc_error
        if unenforced and not detail:
            detail = "unmapped connections on shared inbounds"
        return {"mode": mode, "enforced_users": enforced,
                "unenforced_users": unenforced, "detail": detail}

    def _freeze_reports(self, enforcement):
        """Move current outbox entries into frozen pending reports.

        Each report gets a stable report_id and its deltas are
        subtracted from the outbox at freeze time, so new deltas keep
        accumulating separately while a report is retried verbatim.
        The panel deduplicates on report_id, so retrying after an
        ambiguous failure can neither lose nor double-count bytes.
        """
        outbox = self.state.data["outbox"]
        if not outbox:
            return
        # Bound frozen-report growth while the panel is down: keep
        # merging into the outbox until pending reports drain.
        pending_entries = sum(len(r.get("connections") or [])
                              for r in self.state.data["pending_reports"])
        if pending_entries >= self.cfg.max_outbox_entries:
            return
        entries = [outbox[k] for k in sorted(outbox)]
        expanded = self._expand_chunk(entries)
        chunks = [expanded[i:i + MAX_CONNECTIONS_PER_REPORT]
                  for i in range(0, len(expanded), MAX_CONNECTIONS_PER_REPORT)]
        pieces_remaining = {}
        for piece in expanded:
            pieces_remaining[piece["external_id"]] = \
                pieces_remaining.get(piece["external_id"], 0) + 1
        for chunk in chunks:
            report = {"report_id": uuid.uuid4().hex, "connections": chunk}
            if enforcement is not None:
                report["enforcement"] = enforcement
            self.state.data["pending_reports"].append(report)
            for piece in chunk:
                external_id = piece["external_id"]
                entry = outbox.get(external_id)
                if entry is not None:
                    entry["upload_delta"] = max(
                        0, entry["upload_delta"] - piece["upload_delta"])
                    entry["download_delta"] = max(
                        0, entry["download_delta"] - piece["download_delta"])
                pieces_remaining[external_id] -= 1
                if pieces_remaining[external_id] <= 0:
                    outbox.pop(external_id, None)
        # Frozen reports must be durable before the first send.
        self.state.save()

    def _send_ingest(self, now, summary, enforcement=None):
        """Send frozen reports (or an empty heartbeat to fetch the
        disconnect list). Returns disconnect list from the panel,
        or []. A failed report stays at the head of pending_reports
        and is retried verbatim (same report_id + payload)."""
        if now < self.panel_next_try:
            summary["panel"] = "backoff"
            return []
        self._freeze_reports(enforcement)
        pending = self.state.data["pending_reports"]
        disconnect = []
        if not pending:
            # Heartbeat: still need the disconnect list + tombstones.
            payload_out = {"report_id": uuid.uuid4().hex, "connections": []}
            if enforcement is not None:
                payload_out["enforcement"] = enforcement
            pending = [payload_out]
            heartbeat = True
        else:
            heartbeat = False
        while pending:
            report = pending[0]
            try:
                status, _h, data = self._panel_post(
                    "/api/telemetry/ingest", report)
            except ConnectFailed as exc:
                log.warning("panel connect failed (%s); %d report(s) kept "
                            "for retry", exc, len(pending))
                self._backoff(now)
                summary["panel"] = "connect_failed"
                return []
            except AmbiguousFailure as exc:
                # May or may not have been applied: retrying the same
                # report_id is safe (panel deduplicates), so keep it.
                log.warning("ingest failed ambiguously (%s); report %s "
                            "will be retried verbatim", exc,
                            str(report.get("report_id"))[:8])
                self._backoff(now)
                summary["panel"] = "ambiguous"
                return []
            if status == 200:
                try:
                    payload = json.loads(data.decode("utf-8", "replace"))
                except ValueError:
                    payload = {}
                if not heartbeat:
                    pending.pop(0)
                    self.state.save()
                disconnect = payload.get("disconnect") or []
                if isinstance(payload.get("speed_limits"), list):
                    self.state.data["speed_limits"] = {
                        str(e.get("username")): {
                            "up_kbps": int(e.get("up_kbps") or 0),
                            "down_kbps": int(e.get("down_kbps") or 0)}
                        for e in payload["speed_limits"]
                        if isinstance(e, dict) and e.get("username")}
                rejected = payload.get("rejected_usernames") or []
                if rejected and rejected != self.state.data["last_rejected"]:
                    log.warning("panel rejected unknown username(s) %s "
                                "(no such AZARAKHSH user; their deltas were "
                                "not accounted). Fix the mapping or create "
                                "the user.", ", ".join(rejected))
                self.state.data["last_rejected"] = rejected
                known_rejected = self.state.data.setdefault("rejected_mapped", [])
                for name in rejected:
                    if name not in known_rejected:
                        known_rejected.append(name)
                summary["accepted"] = summary.get("accepted", 0) + int(payload.get("accepted") or 0)
                summary["rejected"] = summary.get("rejected", 0) + int(payload.get("rejected") or 0)
                if payload.get("duplicate"):
                    summary["duplicate_reports"] = \
                        summary.get("duplicate_reports", 0) + 1
                self.panel_backoff = 0.0
                self.panel_next_try = 0.0
                summary["panel"] = "ok"
                if heartbeat:
                    break
            elif status in (400, 401, 403, 404, 409, 413):
                log.error("panel ingest -> HTTP %d (%s); report kept. "
                          "Check VIREON_PANEL_URL and the ingest token.",
                          status,
                          "unauthorized: token wrong or not configured on panel"
                          if status == 401 else "request rejected")
                self._backoff(now)
                summary["panel"] = f"http_{status}"
                return []
            elif 300 <= status < 400:
                log.error("panel ingest -> HTTP %d redirect (not followed); "
                          "fix VIREON_PANEL_URL. Report kept.", status)
                self._backoff(now)
                summary["panel"] = f"http_{status}"
                return []
            else:  # 5xx etc: may have been applied; retry verbatim.
                log.warning("panel ingest -> HTTP %d; report %s will be "
                            "retried verbatim (panel deduplicates)",
                            status, str(report.get("report_id"))[:8])
                self._backoff(now)
                summary["panel"] = f"http_{status}"
                return []
        return disconnect

    # -- disconnect / ack ---------------------------------------------
    def _clash_id_for(self, external_id):
        known = self.state.data["known_external"].get(external_id)
        if known:
            return known
        if external_id.startswith("stats:"):
            return None
        return external_id.split("#", 1)[0]

    def _queue_ack(self, external_id):
        acks = self.state.data["pending_acks"]
        if external_id not in acks:
            acks.append(external_id)
        self.state.data["pending_failed_acks"].pop(external_id, None)

    def _queue_failed_ack(self, external_id, error):
        # Panel marks the disconnect failed (visible, retried); a
        # later successful ack supersedes it.
        if external_id not in self.state.data["pending_acks"]:
            self.state.data["pending_failed_acks"][external_id] = str(error)[:300]

    def _process_disconnects(self, disconnect, live_ids, summary):
        if not disconnect:
            return
        tracked = self.state.data["conns"]
        for item in disconnect:
            if not isinstance(item, dict):
                continue
            external_id = str(item.get("external_id") or "")
            username = str(item.get("username") or "")
            reason = str(item.get("reason") or "")
            if not external_id:
                continue
            if external_id.startswith("stats:"):
                # Synthetic stats entry: no single connection to kill.
                # Close every mapped Clash connection of this user, ack
                # those, but never ack the stats entry itself — unmapped
                # connections of the user may still be live.
                closed_any = False
                if self.clash is not None and live_ids is not None:
                    for clash_id, conn in list(tracked.items()):
                        if conn.get("username") == username and clash_id in live_ids:
                            if self._delete_clash(conn["external_id"], clash_id):
                                closed_any = True
                if external_id not in self._stats_disconnect_warned:
                    self._stats_disconnect_warned.add(external_id)
                    log.warning("panel wants user %s disconnected (%s) but "
                                "traffic is accounted via V2Ray stats, which "
                                "has no per-connection kill; closed mapped "
                                "Clash connections: %s. The stats entry is "
                                "not acked. Enforcement needs the user "
                                "removed/disabled in the core config (sync) "
                                "or username-mapped Clash connections.",
                                username, reason, "yes" if closed_any else "none mapped")
                summary["disconnect_unacked"] = summary.get("disconnect_unacked", 0) + 1
                continue
            if self.clash is None:
                log.warning("panel wants %s disconnected (%s) but Clash API "
                            "is disabled; cannot close, not acking",
                            external_id, reason)
                summary["disconnect_unacked"] = summary.get("disconnect_unacked", 0) + 1
                continue
            clash_id = self._clash_id_for(external_id)
            if live_ids is not None and clash_id not in live_ids:
                if external_id in self.state.data["known_external"]:
                    # We reported it before and it is no longer live:
                    # it is actually closed, ack truthfully.
                    self._queue_ack(external_id)
                    self.state.data["pending_disconnects"].pop(external_id, None)
                else:
                    log.warning("panel wants unknown connection %s "
                                "disconnected (%s); not seen by this agent, "
                                "not acking (another core may own it)",
                                external_id, reason)
                    summary["disconnect_unacked"] = summary.get("disconnect_unacked", 0) + 1
                continue
            if live_ids is None:
                log.warning("cannot verify/close %s: Clash poll failed; "
                            "not acking", external_id)
                summary["disconnect_unacked"] = summary.get("disconnect_unacked", 0) + 1
                continue
            if self._delete_clash(external_id, clash_id):
                summary["disconnect_issued"] = summary.get("disconnect_issued", 0) + 1
            else:
                summary["disconnect_unacked"] = summary.get("disconnect_unacked", 0) + 1

    def _delete_clash(self, external_id, clash_id):
        try:
            status = self.clash.close_connection(clash_id)
        except Exception as exc:
            log.warning("clash DELETE /connections/%s failed (%s); not acking",
                        clash_id[:8], exc)
            self._queue_failed_ack(external_id, f"clash delete failed: {exc}")
            return False
        if status in (200, 204, 404):
            # Ack only after a fresh snapshot confirms it is gone.
            self.state.data["pending_disconnects"][external_id] = clash_id
            return True
        log.warning("clash DELETE /connections/%s -> HTTP %d; not acking",
                    clash_id[:8], status)
        self._queue_failed_ack(external_id, f"clash delete HTTP {status}")
        return False

    def _verify_pending_disconnects(self, summary):
        pending = self.state.data["pending_disconnects"]
        if not pending or self.clash is None:
            return
        try:
            conns = self.clash.get_connections()
        except Exception as exc:
            log.warning("disconnect verification poll failed (%s); acks deferred", exc)
            return
        live_ids = {c["clash_id"] for c in conns}
        for external_id, clash_id in list(pending.items()):
            if clash_id not in live_ids:
                del pending[external_id]
                self._queue_ack(external_id)
                summary["disconnect_verified"] = summary.get("disconnect_verified", 0) + 1
            else:
                log.warning("connection %s still live after DELETE; "
                            "will retry, not acking", clash_id[:8])

    def _send_acks(self, now, summary):
        acks = self.state.data["pending_acks"]
        failed = self.state.data["pending_failed_acks"]
        if not acks and not failed:
            return
        if now < self.panel_next_try and summary.get("panel") != "ok":
            return
        acked = 0
        while acks or failed:
            batch = list(acks[:MAX_CONNECTIONS_PER_REPORT])
            failed_batch = dict(list(failed.items())
                                [:MAX_CONNECTIONS_PER_REPORT - len(batch)])
            payload = {"report_id": uuid.uuid4().hex,
                       "external_ids": batch,
                       "acks": [{"external_id": ext, "status": "failed",
                                 "error": err}
                                for ext, err in failed_batch.items()]}
            try:
                status, _h, _data = self._panel_post(
                    "/api/telemetry/ack", payload)
            except (ConnectFailed, AmbiguousFailure) as exc:
                # Ack is idempotent on the panel: safe to retry later.
                log.warning("ack delivery failed (%s); will retry (%d pending)",
                            exc, len(acks) + len(failed))
                break
            if status != 200:
                log.warning("panel ack -> HTTP %d; will retry (%d pending)",
                            status, len(acks) + len(failed))
                break
            acked += len(batch)
            del acks[:len(batch)]
            for ext in failed_batch:
                failed.pop(ext, None)
        if acked:
            summary["acked"] = acked

    # -- cycle ----------------------------------------------------------
    def cycle(self, now=None):
        now = time.time() if now is None else now
        summary = {"live": 0, "unmapped": 0, "ended": 0,
                   "clash_ok": None, "v2ray_ok": None, "sudoku_ok": None,
                   "panel": None}
        source = self.cfg.traffic_source
        use_v2ray = bool(self.cfg.v2ray_stats_addr) and source in ("auto", "v2ray")
        # Traffic comes from exactly one source to avoid double counting.
        # auto+v2ray configured: v2ray deltas, Clash presence only; if
        # the stats poll fails, no traffic this cycle (cumulative
        # counters cover the gap next poll) rather than falling back to
        # Clash deltas, which would double-count when stats return.
        traffic_from_clash = not use_v2ray
        live_ids = None
        if self.clash is not None:
            live_ids = self._poll_clash(now, traffic_from_clash, summary)
        if use_v2ray:
            self._poll_v2ray(now, summary)
        if self.sudoku is not None:
            self._poll_sudoku(now, summary)
        self._cap_outbox()
        enforcement = self._enforce_speed(now, summary)
        self._observed = {}
        self._mapped_users = set()
        self.state.save()  # outbox durable before sending
        disconnect = self._send_ingest(now, summary, enforcement)
        self._process_disconnects(disconnect, live_ids, summary)
        self._verify_pending_disconnects(summary)
        self._send_acks(now, summary)
        self.state.save()
        summary["outbox"] = len(self.state.data["outbox"])
        summary["pending_reports"] = len(self.state.data["pending_reports"])
        summary["pending_acks"] = len(self.state.data["pending_acks"])
        return summary

    def run(self, once=False):
        stopping = {"flag": False}

        def _stop(signum, _frame):
            stopping["flag"] = True
            log.info("signal %d received; stopping after this cycle", signum)

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        log.info("vireon-agent %s starting: %s", VERSION,
                 json.dumps(self.cfg.redacted()))
        if self.cfg.panel_tls_insecure:
            log.warning("VIREON_PANEL_TLS_INSECURE is on: panel TLS "
                        "certificate is NOT verified")
        if not self.cfg.state_file:
            log.warning("VIREON_STATE_FILE empty: state is memory-only; "
                        "agent restart loses pending deltas and baselines")
        while not stopping["flag"]:
            started = time.monotonic()
            try:
                summary = self.cycle()
                log.debug("cycle: %s", summary)
            except Exception:
                log.exception("cycle failed unexpectedly; continuing")
            if once:
                break
            elapsed = time.monotonic() - started
            wait = max(0.5, self.cfg.poll_seconds - elapsed)
            deadline = time.monotonic() + wait
            while not stopping["flag"] and time.monotonic() < deadline:
                time.sleep(min(0.5, deadline - time.monotonic()))
        log.info("vireon-agent stopped")
        return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AZARAKHSH core telemetry agent (sing-box Clash API + "
                    "V2Ray stats -> panel ingest)")
    parser.add_argument("--once", action="store_true",
                        help="run one poll/report cycle and exit")
    parser.add_argument("--check-config", action="store_true",
                        help="print redacted config and exit")
    parser.add_argument("--version", action="version",
                        version=f"vireon-agent {VERSION}")
    args = parser.parse_args(argv)
    try:
        config = Config.from_env()
    except Exception as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr)
    if args.check_config:
        print(json.dumps(config.redacted(), indent=2))
        return 0
    return Agent(config).run(once=args.once)


if __name__ == "__main__":
    sys.exit(main())
