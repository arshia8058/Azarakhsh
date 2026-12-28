#!/usr/bin/env python3
"""Sync the AmneziaWG server config from the panel API.

Plain WireGuard is served by sing-box; the AmneziaWG variant (same
keys/peers, obfuscated handshake for DPI-heavy networks) is served
by the amneziawg-go sidecar (scripts/awg_server.sh). The panel is
the single source of truth for peers + obfuscation params:

  GET /api/protocols/wireguard/server-config  ->  awg_config (text)

Rules: config only from the panel API (never the DB); abort on any
`enc:` ciphertext; the conf is validated with the proxy's strict
parser BEFORE saving (valid keys/params/peers — never save a conf
the sidecar would refuse or silently fail handshakes with);
atomic write mode 600 (carries the server private key), only when
changed, with mode repair on an unchanged-but-loosened file;
restart via VIREON_AWG_RESTART_CMD after a change, rollback
(restore + restart) on failure; whole sync under an flock. If
AmneziaWG (or WireGuard) is disabled in the panel (no awg_config),
the conf is REMOVED and the sidecar stopped via
VIREON_AWG_STOP_CMD (falling back to the restart command, which
cannot bring the sidecar up without a conf) — leaving a stale conf
behind kept disabled/expired peers connecting. A failed/missing
stop is retryable: a disable-pending marker makes the next poll
re-run the stop instead of forgetting it. A change/removal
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
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from awg_proxy import parse_awg_conf  # noqa: E402
from sync_inbounds import (atomic_write, clear_disable_pending,  # noqa: E402
                           cmd_timeout_from_env, disable_pending_path,
                           file_lock, make_opener, mark_disable_pending,
                           repair_mode, warn_missing_cmd)

# Hard timeout for every sync subprocess: a hung restart/check must
# never hold the sync lock and freeze all later syncs. Hardened
# parsing (garbage/0/huge env) lives in sync_inbounds.
CMD_TIMEOUT = cmd_timeout_from_env()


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
        return subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL, timeout=CMD_TIMEOUT).returncode
    except subprocess.TimeoutExpired:
        print(f"ERROR: command timed out after {CMD_TIMEOUT:g}s: {cmd}",
              file=sys.stderr)
        return 124


def _atomic_write_600(dest, text):
    atomic_write(dest, text, 0o600)


def validate_awg_config(conf):
    """Real validation before anything is saved: the exact strict
    parser the proxy starts with (valid server PrivateKey, Jc/
    Jmin/Jmax/S1/S2/H1-H4 in range and distinct, valid peer keys/
    AllowedIPs without duplicates, upstream != listen port).
    The old "[Interface] + ListenPort substring" check happily
    saved confs the sidecar then refused — or worse, started
    with and silently failed every handshake. Returns params."""
    params, _upstream = parse_awg_conf(conf)
    return params


def _disable_awg(dest, restart_cmd, stop_cmd):
    """Remove the conf and stop the sidecar, retryably.

    The disable-pending marker is written BEFORE the conf is
    removed and cleared only when the stop actually succeeded
    (or the restart-command fallback proved the sidecar cannot
    come up). A failed/missing stop therefore retries on the
    next poll instead of being forgotten because the conf is
    already gone — the old behaviour left the sidecar serving
    revoked peers indefinitely. Returns 'disabled'."""
    had_conf = os.path.exists(dest)
    pending = os.path.exists(disable_pending_path(dest))
    if not had_conf and not pending:
        return "disabled"  # never ran / already stopped: no-op
    mark_disable_pending(dest)
    if had_conf:
        os.unlink(dest)
    cmd = stop_cmd or restart_cmd
    if not cmd or not cmd.strip():
        warn_missing_cmd(
            "VIREON_AWG_STOP_CMD (or VIREON_AWG_RESTART_CMD)",
            "stop",
            "AmneziaWG config removed from disk (disabled in panel)")
        return "disabled"  # marker stays: retried once a cmd exists
    rc = _run(cmd)
    if rc != 0 and stop_cmd:
        raise RuntimeError(
            "awg stop command failed after removing config; "
            "will retry on next sync")
    # With only a restart command, a non-zero exit is expected:
    # the sidecar cannot start without its conf, i.e. it stopped.
    clear_disable_pending(dest)
    return "disabled"


def apply_awg_config(conf, dest, restart_cmd="", stop_cmd=""):
    """Install conf (or remove + stop when conf is empty/disabled).
    Returns 'unchanged', 'applied' or 'disabled'. Raises ValueError
    for an invalid conf (nothing saved) and RuntimeError when a
    restart/stop fails (restart: after rolling back + restarting;
    stop: retryable via the disable-pending marker)."""
    if not conf:
        return _disable_awg(dest, restart_cmd, stop_cmd)
    # Validate BEFORE comparing/saving: an invalid panel conf must
    # never reach disk, and an invalid conf already on disk must
    # not be reported "unchanged" forever.
    validate_awg_config(conf)
    old = None
    if os.path.exists(dest):
        with open(dest) as f:
            old = f.read()
    if old == conf:
        # Mode repair: a conf loosened to 644 (older version, hand
        # edit) carries the server private key; tighten in place.
        # Content is identical, so no restart is needed. A stale
        # disable marker is cleared: the panel wants it enabled.
        repair_mode(dest, 0o600)
        clear_disable_pending(dest)
        return "unchanged"
    _atomic_write_600(dest, conf)
    clear_disable_pending(dest)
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
