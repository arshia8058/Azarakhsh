#!/usr/bin/env python3
"""Sync the official Sudoku sidecar config from the panel API.

Sudoku is an independent protocol served by the official
SUDOKU-ASCII/sudoku sidecar (GPL-3.0 binary installed separately by
scripts/install_sudoku.sh), not by sing-box or Xray. The panel is
the single source of truth:

  GET /api/protocols/sudoku/server-config
      -> {sudoku_enabled, sudoku_verified, sudoku_config_json, config}

Rules (same as sync_awg.py): config only from the panel API (never
the DB); abort on any `enc:` ciphertext; atomic write mode 600
(carries the controller secret), only when changed; restart via
VIREON_SUDOKU_RESTART_CMD after a change, rollback (restore +
restart) on failure; whole sync under an flock.

The sidecar is stopped (config removed, VIREON_SUDOKU_STOP_CMD or
the restart command) when Sudoku is disabled in the panel OR the
whitelist is empty: an empty `users` list must never risk an open
server, and a stale config would keep revoked users connecting.
A change/removal with empty VIREON_SUDOKU_RESTART_CMD/STOP_CMD
logs a loud stderr WARNING and still exits 0 (watcher loop
semantics unknown; see sync_inbounds.py) — the running sidecar
keeps the old whitelist until restarted.

Auth: same as sync_inbounds.py; the account must be owner/admin
(server-config contains the master public key + controller secret).
"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sync_inbounds import (atomic_write, clear_disable_pending,  # noqa: E402
                           cmd_timeout_from_env, disable_pending_path,
                           file_lock, make_opener, mark_disable_pending,
                           repair_mode, warn_missing_cmd)

# Hard timeout for every sync subprocess: a hung restart/check must
# never hold the sync lock and freeze all later syncs. Hardened
# parsing (garbage/0/huge env) lives in sync_inbounds.
CMD_TIMEOUT = cmd_timeout_from_env()

HTTPMASK_MODES = ("legacy", "stream", "poll", "ws", "auto")
_HEX16 = re.compile(r"^[0-9a-fA-F]{16}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def fetch_sudoku_config(panel_url, opener):
    """Return (enabled, config_text). Raises ValueError on enc:."""
    url = panel_url.rstrip("/") + "/api/protocols/sudoku/server-config"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    text = data.get("sudoku_config_json") or ""
    if not text and isinstance(data.get("config"), dict):
        text = json.dumps(data["config"], indent=2) + "\n"
    enabled = bool(data.get("sudoku_enabled"))
    # Ciphertext check only on the install path: when disabled,
    # whatever stale/garbage body the panel emits must not block
    # removing the config and stopping the sidecar.
    if enabled and "enc:" in text:
        raise ValueError("ciphertext (enc:) in sudoku config; aborting")
    return enabled, text


def validate_sudoku_config(text):
    """Parse + shape-check; return the whitelist size.

    Refuses anything that is not the official sidecar shape with a
    hash-only whitelist (a 128-hex private key here would leak
    client credentials into the server config file)."""
    try:
        cfg = json.loads(text)
    except Exception as e:
        raise ValueError(f"sudoku config not json: {e}")
    if not isinstance(cfg, dict):
        raise ValueError("sudoku config must be a JSON object")
    if cfg.get("mode") != "server":
        raise ValueError("sudoku mode must be server")
    port = cfg.get("local_port")
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("sudoku local_port out of range")
    if not _HEX64.match(str(cfg.get("key") or "")):
        raise ValueError("sudoku key must be the 64-hex master public key")
    users = cfg.get("users")
    if not isinstance(users, list):
        raise ValueError("sudoku users whitelist missing (open server refused)")
    seen = set()
    for u in users:
        key = str(u.get("key") or "") if isinstance(u, dict) else ""
        if not _HEX16.match(key):
            raise ValueError("sudoku whitelist key must be a 16-hex user hash")
        if key in seen:
            raise ValueError("sudoku duplicate whitelist hash")
        seen.add(key)
    mode = ((cfg.get("httpmask") or {}).get("mode") or "")
    if mode not in HTTPMASK_MODES:
        raise ValueError("sudoku httpmask.mode invalid")
    if not isinstance(cfg.get("enable_pure_downlink"), bool):
        raise ValueError("sudoku enable_pure_downlink must be bool")
    if cfg.get("padding_min") != 5 or cfg.get("padding_max") != 15:
        raise ValueError("sudoku padding must be 5/15 (short-link parser fixes it)")
    return len(users)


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


def _whitelist_is_empty(text):
    """Lenient empty-whitelist probe for the disable path: True
    only when the body parses as an object with users == [].
    Anything else returns False and full validation decides."""
    try:
        cfg = json.loads(text)
    except Exception:
        return False
    return isinstance(cfg, dict) and cfg.get("users") == []


def _disable_sudoku(dest, restart_cmd, stop_cmd):
    """Remove the config and stop the sidecar, retryably (same
    disable-pending marker as sync_awg.py): a failed/missing stop
    is retried on the next poll instead of forgotten once the
    config file is gone."""
    had_conf = os.path.exists(dest)
    pending = os.path.exists(disable_pending_path(dest))
    if not had_conf and not pending:
        return "disabled"
    mark_disable_pending(dest)
    if had_conf:
        os.unlink(dest)
    cmd = stop_cmd or restart_cmd
    if not cmd or not cmd.strip():
        warn_missing_cmd(
            "VIREON_SUDOKU_STOP_CMD (or VIREON_SUDOKU_RESTART_CMD)",
            "stop",
            "Sudoku config removed from disk (disabled in panel)")
        return "disabled"  # marker stays: retried once a cmd exists
    if _run(cmd) != 0 and stop_cmd:
        raise RuntimeError(
            "sudoku stop command failed after removing config; "
            "will retry on next sync")
    # With only a restart command, a non-zero exit is expected:
    # the sidecar cannot start without its config, i.e. it stopped.
    clear_disable_pending(dest)
    return "disabled"


def apply_sudoku_config(enabled, text, dest, restart_cmd="", stop_cmd=""):
    """Install config, or remove + stop when disabled/empty whitelist.
    Returns 'unchanged', 'applied' or 'disabled'. Raises ValueError
    for a malformed ENABLED config (file untouched) and RuntimeError
    when a restart fails (after rolling back + restarting) or a
    stop fails (retryable via the disable-pending marker).

    Disable is decided BEFORE full validation: a disabled panel
    state (or an empty whitelist) must stop the sidecar even when
    the emitted config body is malformed — validating first raised
    and left the stale whitelist serving revoked users."""
    if not enabled or not (text or "").strip() or _whitelist_is_empty(text):
        return _disable_sudoku(dest, restart_cmd, stop_cmd)
    validate_sudoku_config(text)
    old = None
    if os.path.exists(dest):
        with open(dest) as f:
            old = f.read()
    if old == text:
        repair_mode(dest, 0o600)
        clear_disable_pending(dest)
        return "unchanged"
    _atomic_write_600(dest, text)
    clear_disable_pending(dest)
    if restart_cmd and _run(restart_cmd) != 0:
        if old is None:
            if os.path.exists(dest):
                os.unlink(dest)
        else:
            _atomic_write_600(dest, old)
        if _run(restart_cmd) != 0:
            print("sudoku rollback restart also failed", file=sys.stderr)
        raise RuntimeError("sudoku restart failed; rolled back config")
    if not restart_cmd or not restart_cmd.strip():
        warn_missing_cmd(
            "VIREON_SUDOKU_RESTART_CMD", "restart",
            "Sudoku config changed on disk")
    return "applied"


def main():
    panel_url = os.environ.get("VIREON_PANEL_URL", "http://127.0.0.1:18080")
    dest = os.environ.get("VIREON_SUDOKU_CONFIG", "sudoku-server.json")
    restart_cmd = os.environ.get("VIREON_SUDOKU_RESTART_CMD", "")
    stop_cmd = os.environ.get("VIREON_SUDOKU_STOP_CMD", "")
    with file_lock(dest):
        opener = make_opener(panel_url)
        try:
            enabled, text = fetch_sudoku_config(panel_url, opener)
            result = apply_sudoku_config(enabled, text, dest,
                                         restart_cmd, stop_cmd)
        except (ValueError, RuntimeError) as e:
            print(str(e), file=sys.stderr)
            return 1
    if result == "disabled":
        print("sudoku disabled or no whitelisted users; "
              "config removed, sidecar stopped")
    elif result == "unchanged":
        print("sudoku config unchanged")
    else:
        print(f"sudoku config updated: {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
