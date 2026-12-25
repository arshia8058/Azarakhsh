#!/usr/bin/env python3
"""Sync the AmneziaWG server config from the panel API.

Plain WireGuard is served by sing-box; the AmneziaWG variant (same
keys/peers, obfuscated handshake for DPI-heavy networks) is served
by the amneziawg-go sidecar (scripts/awg_server.sh). The panel is
the single source of truth for peers + obfuscation params:

  GET /api/protocols/wireguard/server-config  ->  awg_config (text)

Rules: config only from the panel API (never the DB); abort on any
`enc:` ciphertext; atomic write mode 600 (carries the server
private key), only when changed; restart via VIREON_AWG_RESTART_CMD
after a change, rollback (restore + restart) on failure; whole sync
under an flock. If AmneziaWG (or WireGuard) is disabled in the panel
(no awg_config), the conf is REMOVED and the sidecar stopped via
VIREON_AWG_STOP_CMD (falling back to the restart command, which
cannot bring the sidecar up without a conf) — leaving a stale conf
behind kept disabled/expired peers connecting. A change/removal
with empty VIREON_AWG_RESTART_CMD/STOP_CMD logs a loud stderr
WARNING and still exits 0 (watcher loop semantics unknown; see
sync_inbounds.py) — the running sidecar keeps the old peers
until restarted.

Auth: same as sync_inbounds.py; the account must be owner/admin
(server-config contains core secrets).
"""
import json
import os
import subprocess

# Hard timeout for every sync subprocess: a hung restart/check must
# never hold the sync lock and freeze all later syncs.
CMD_TIMEOUT = float(os.environ.get("VIREON_SYNC_CMD_TIMEOUT", "25"))
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sync_inbounds import (file_lock, make_opener,  # noqa: E402
                           warn_missing_cmd)


def fetch_awg_config(panel_url, opener):
    url = panel_url.rstrip("/") + "/api/protocols/wireguard/server-config"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    conf = data.get("awg_config") or ""
    if "enc:" in conf:
        raise ValueError("ciphertext (enc:) in awg_config; aborting")
    return conf


def _run(cmd):
    if not cmd or not cmd.strip():
        return 0
    try:
        return subprocess.run(cmd, shell=True, timeout=CMD_TIMEOUT).returncode
    except subprocess.TimeoutExpired:
        print(f"ERROR: command timed out after {CMD_TIMEOUT:g}s: {cmd}",
              file=sys.stderr)
        return 124


def _atomic_write_600(dest, text):
    directory = os.path.dirname(os.path.abspath(dest))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".awg0.",
                               suffix=".conf")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def apply_awg_config(conf, dest, restart_cmd="", stop_cmd=""):
    """Install conf (or remove + stop when conf is empty/disabled).
    Returns 'unchanged', 'applied' or 'disabled'. Raises RuntimeError
    when a restart fails (after rolling back + restarting)."""
    old = None
    if os.path.exists(dest):
        with open(dest) as f:
            old = f.read()
    if not conf:
        # Disabled in the panel: remove the conf and stop the
        # sidecar. Only act when a conf was present (it was running);
        # repeated polls with no conf are a no-op.
        if old is None:
            return "disabled"
        os.unlink(dest)
        cmd = stop_cmd or restart_cmd
        if not cmd or not cmd.strip():
            warn_missing_cmd(
                "VIREON_AWG_STOP_CMD (or VIREON_AWG_RESTART_CMD)",
                "stop",
                "AmneziaWG config removed from disk (disabled in panel)")
        if cmd and _run(cmd) != 0 and stop_cmd:
            raise RuntimeError(
                "awg stop command failed after removing config")
        # With only a restart command, a non-zero exit is expected:
        # the sidecar cannot start without its conf, i.e. it stopped.
        return "disabled"
    if "[Interface]" not in conf or "ListenPort" not in conf:
        raise ValueError("awg_config malformed; leaving config untouched")
    if old == conf:
        return "unchanged"
    _atomic_write_600(dest, conf)
    if restart_cmd and _run(restart_cmd) != 0:
        # Roll back and restart on the previous config so the
        # sidecar is not left down / on a half-applied peer list.
        if old is None:
            if os.path.exists(dest):
                os.unlink(dest)
        else:
            _atomic_write_600(dest, old)
        if _run(restart_cmd) != 0:
            print("awg rollback restart also failed", file=sys.stderr)
        raise RuntimeError("awg restart failed; rolled back config")
    if not restart_cmd or not restart_cmd.strip():
        warn_missing_cmd(
            "VIREON_AWG_RESTART_CMD", "restart",
            "AmneziaWG config changed on disk")
    return "applied"


def main():
    panel_url = os.environ.get("VIREON_PANEL_URL", "http://127.0.0.1:18080")
    dest = os.environ.get("VIREON_AWG_CONFIG", "awg0.conf")
    restart_cmd = os.environ.get("VIREON_AWG_RESTART_CMD", "")
    stop_cmd = os.environ.get("VIREON_AWG_STOP_CMD", "")
    with file_lock(dest):
        opener = make_opener(panel_url)
        conf = fetch_awg_config(panel_url, opener)
        try:
            result = apply_awg_config(conf, dest, restart_cmd, stop_cmd)
        except (ValueError, RuntimeError) as e:
            print(str(e), file=sys.stderr)
            return 1
    if result == "disabled":
        print("amneziawg disabled in panel; config removed, sidecar stopped")
    elif result == "unchanged":
        print("awg config unchanged")
    else:
        print(f"awg config updated: {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
