#!/usr/bin/env python3
"""Sync + launch Shadowsocks-WS v2ray-plugin bridges.

The panel core-config API reports SS-WS inbounds under "bridges"
(kind=v2ray-plugin, listen=127.0.0.1:<internal>, upstream=direct SS
port, host/path for the WS upgrade). sing-box cannot terminate
them (its shadowsocks inbound has no transport), so host tooling
must run the real v2ray-plugin in server mode per bridge.
Previously NOTHING consumed "bridges": the installer killed
ss_ws_server.sh in run-cores.sh but never started a bridge, so
every SS-WS config reached nginx and died at a dead upstream
(no ping) while WS vless/vmess/trojan worked.

  sync mode (default): fetch bridges, validate, write
    $VIREON_SS_WS_BRIDGES (default ss-ws-bridges.json) atomically
    only when changed, restart via VIREON_SS_WS_RESTART_CMD.
  --launch: read the bridges file and run one v2ray-plugin child
    per bridge (used by the generated run-cores.sh).

Auth: same as sync_inbounds.py (owner/admin; core-config carries
core secrets, bridges themselves do not).
"""
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sync_inbounds import (atomic_write, cmd_timeout_from_env,  # noqa: E402
                           file_lock, make_opener, warn_missing_cmd)

CMD_TIMEOUT = cmd_timeout_from_env()
_HOSTPORT = re.compile(r"^127\.0\.0\.1:(\d{1,5})$")


def _port(value, what):
    m = _HOSTPORT.match(str(value or ""))
    if not m or not (1 <= int(m.group(1)) <= 65535):
        raise ValueError(f"ss-ws bridge {what} must be 127.0.0.1:<port>, "
                         f"got {value!r}")
    return int(m.group(1))


def normalize_bridges(raw):
    """Validate panel bridges -> [{tag,listen_port,upstream_port,
    host,path}] sorted by listen_port. Raises on anything the
    launcher could not safely run (non-loopback, dup port, no
    upstream/host/path)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("panel bridges must be a list")
    out, seen = [], set()
    for b in raw:
        if not isinstance(b, dict) or b.get("kind") != "v2ray-plugin":
            continue
        listen = _port(b.get("listen"), "listen")
        if listen in seen:
            raise ValueError(f"duplicate ss-ws bridge listen port {listen}")
        seen.add(listen)
        upstream = _port(b.get("upstream"), "upstream")
        if upstream == listen:
            raise ValueError("ss-ws bridge upstream equals listen (loop)")
        host = str(b.get("host") or "").strip()
        path = str(b.get("path") or "").strip()
        if not host or any(c.isspace() for c in host):
            raise ValueError("ss-ws bridge host missing/invalid")
        if not path.startswith("/") or any(c.isspace() for c in path):
            raise ValueError("ss-ws bridge path missing/invalid")
        out.append({"tag": str(b.get("tag") or f"ss-ws-{listen}"),
                    "listen_port": listen, "upstream_port": upstream,
                    "host": host, "path": path})
    return sorted(out, key=lambda b: b["listen_port"])


def fetch_bridges(panel_url, opener):
    url = panel_url.rstrip("/") + "/api/inbounds/config?engine=singbox"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    if not isinstance(data, dict):
        raise ValueError(f"unexpected panel config response from {url}")
    return normalize_bridges(data.get("bridges"))


def apply_bridges(bridges, dest, restart_cmd=""):
    text = json.dumps(bridges, indent=2, sort_keys=True) + "\n"
    old = None
    if os.path.exists(dest):
        with open(dest) as f:
            old = f.read()
    if old == text:
        return "unchanged"
    atomic_write(dest, text, 0o600)
    if restart_cmd and restart_cmd.strip():
        proc = subprocess.run(restart_cmd, shell=True,
                              stdin=subprocess.DEVNULL,
                              timeout=CMD_TIMEOUT)
        if proc.returncode != 0:
            # Roll back so next poll retries instead of "unchanged".
            if old is None:
                os.unlink(dest)
            else:
                atomic_write(dest, old, 0o600)
            raise RuntimeError(
                f"ss-ws restart command failed ({proc.returncode})")
    else:
        warn_missing_cmd("VIREON_SS_WS_RESTART_CMD", "restart",
                         "SS-WS bridges changed on disk")
    return "applied"


def plugin_argv(bridge, plugin):
    return [plugin, "-server", "-mode", "websocket", "-mux", "0",
            "-host", bridge["host"], "-path", bridge["path"],
            "-localAddr", "127.0.0.1",
            "-localPort", str(bridge["listen_port"]),
            "-remoteAddr", "127.0.0.1",
            "-remotePort", str(bridge["upstream_port"])]


def find_plugin():
    plugin = os.environ.get("VIREON_V2RAY_PLUGIN", "")
    if plugin:
        return plugin
    for cand in ("cores/v2ray-plugin", "/opt/vireon/v2ray-plugin",
                 "v2ray-plugin"):
        if os.access(cand, os.X_OK) or cand == "v2ray-plugin":
            return cand
    return "v2ray-plugin"


def launch(dest):
    with open(dest) as f:
        bridges = normalize_bridges([
            {"kind": "v2ray-plugin", "tag": b.get("tag"),
             "listen": f"127.0.0.1:{b.get('listen_port')}",
             "upstream": f"127.0.0.1:{b.get('upstream_port')}",
             "host": b.get("host"), "path": b.get("path")}
            for b in json.load(f)])
    if not bridges:
        print("ss-ws: no bridges configured")
        return 0
    plugin = find_plugin()
    children = []
    for b in bridges:
        print(f"ss-ws bridge {b['tag']}: 127.0.0.1:{b['listen_port']} "
              f"-> 127.0.0.1:{b['upstream_port']} host={b['host']} "
              f"path={b['path']}", flush=True)
        children.append(subprocess.Popen(
            plugin_argv(b, plugin), stdin=subprocess.DEVNULL))
    try:
        while True:
            for c in children:
                rc = c.poll()
                if rc is not None:
                    for other in children:
                        other.terminate()
                    print(f"ss-ws bridge exited rc={rc}", file=sys.stderr)
                    return rc or 1
            time.sleep(2)
    except KeyboardInterrupt:
        for c in children:
            c.terminate()
        return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    dest = os.environ.get("VIREON_SS_WS_BRIDGES", "ss-ws-bridges.json")
    if "--launch" in argv:
        return launch(dest)
    panel_url = os.environ.get("VIREON_PANEL_URL", "http://127.0.0.1:18080")
    restart_cmd = os.environ.get("VIREON_SS_WS_RESTART_CMD", "")
    with file_lock(dest):
        opener = make_opener(panel_url)
        try:
            bridges = fetch_bridges(panel_url, opener)
            result = apply_bridges(bridges, dest, restart_cmd)
        except (ValueError, RuntimeError) as e:
            print(str(e), file=sys.stderr)
            return 1
    print(f"ss-ws bridges {result}: {len(bridges)} bridge(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
