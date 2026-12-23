#!/usr/bin/env python3
"""Sync the telemt MTProto config from the panel API.

MTProto in AZARAKHSH is served by telemt, not mtg: mtg v2 removed
sponsored-channel (adtag) support. Transport mode is automatic:
middle-proxy only while a sponsor adtag is active (the ME hop is
required to present it but costs latency/throughput), direct-DC
otherwise for speed. The panel is
the single source of truth:

  GET /api/protocols/mtproto/server-config
      -> {mtproto_enabled, telemt_config_toml, config{...}}

Rules (same as sync_sudoku.py): config only from the panel API (never
the DB); abort on any `enc:` ciphertext; validate shape (mode line
present and consistent with any ad tags, [access.users] secrets
exactly 32 hex, ad tags exactly 32 hex —
telemt silently disables an invalid global ad_tag, so we refuse it
here instead); atomic write mode 600 (carries proxy secrets), only
when changed; restart via VIREON_MTPROTO_RESTART_CMD after a change,
rollback (restore + restart) on failure; whole sync under an flock.
telemt hot-reloads users/ad tags, but a restart is the safe uniform
path for port/SNI/mode changes too.

When MTProto is disabled in the panel the config is removed and the
core stopped (VIREON_MTPROTO_STOP_CMD or the restart command), so a
stale config never keeps revoked secrets connecting.

Auth: same as sync_inbounds.py; the account must be owner/admin
(server-config carries every proxy secret).
"""
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sync_inbounds import file_lock, make_opener  # noqa: E402

_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_USER_LINE = re.compile(r'^([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"\s*$')


def fetch_mtproto_config(panel_url, opener):
    """Return (enabled, config_text). Raises ValueError on enc:."""
    url = panel_url.rstrip("/") + "/api/protocols/mtproto/server-config"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    text = data.get("telemt_config_toml") or ""
    if not text and isinstance(data.get("config"), dict):
        text = data["config"].get("telemt_config_toml") or ""
    if "enc:" in text:
        raise ValueError("ciphertext (enc:) in mtproto config; aborting")
    return bool(data.get("mtproto_enabled", True)), text


def _section_lines(text, section):
    out, active = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            active = stripped == f"[{section}]"
            continue
        if active and stripped and not stripped.startswith("#"):
            out.append(stripped)
    return out


def validate_mtproto_config(text):
    """Shape-check the telemt TOML; return the secret-group count."""
    middle = "use_middle_proxy = true" in text
    direct = "use_middle_proxy = false" in text
    if middle == direct:
        raise ValueError("telemt config must set use_middle_proxy "
                         "exactly once (true or false)")
    users = {}
    for line in _section_lines(text, "access.users"):
        m = _USER_LINE.match(line)
        if not m or not _HEX32.match(m.group(2)):
            raise ValueError("telemt [access.users] secret must be 32 hex")
        users[m.group(1)] = m.group(2).lower()
    if not users:
        raise ValueError("telemt [access.users] empty (open proxy refused)")
    if len(set(users.values())) != len(users):
        raise ValueError("telemt duplicate secret across groups")
    for line in _section_lines(text, "access.user_ad_tags"):
        m = _USER_LINE.match(line)
        if not m or m.group(1) not in users or not _HEX32.match(m.group(2)):
            raise ValueError("telemt user_ad_tags must map a known user "
                             "to a 32-hex adtag")
    m = re.search(r'(?m)^ad_tag\s*=\s*"([^"]*)"', text)
    if m and not _HEX32.match(m.group(1)):
        raise ValueError("telemt global ad_tag must be 32 hex")
    # An adtag can only be presented in middle-proxy mode; a direct
    # config carrying tags would silently never show the channel.
    if direct and (m or _section_lines(text, "access.user_ad_tags")):
        raise ValueError("telemt ad tags require use_middle_proxy = true")
    m = re.search(r'(?m)^port\s*=\s*(\d+)\s*$', text)
    if not m or not (1 <= int(m.group(1)) <= 65535):
        raise ValueError("telemt server port out of range")
    return len(users)


def _run(cmd):
    if not cmd or not cmd.strip():
        return 0
    return subprocess.run(cmd, shell=True).returncode


def _atomic_write_600(dest, text):
    directory = os.path.dirname(os.path.abspath(dest))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".telemt.",
                               suffix=".toml")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def apply_mtproto_config(enabled, text, dest, restart_cmd="", stop_cmd=""):
    """Install config, or remove + stop when disabled.
    Returns 'unchanged', 'applied' or 'disabled'."""
    old = None
    if os.path.exists(dest):
        with open(dest) as f:
            old = f.read()
    if enabled:
        validate_mtproto_config(text)
    if not enabled:
        if old is None:
            return "disabled"
        os.unlink(dest)
        cmd = stop_cmd or restart_cmd
        if cmd and _run(cmd) != 0 and stop_cmd:
            raise RuntimeError("mtproto stop command failed after "
                               "removing config")
        return "disabled"
    if old == text:
        return "unchanged"
    _atomic_write_600(dest, text)
    if restart_cmd and _run(restart_cmd) != 0:
        if old is None:
            if os.path.exists(dest):
                os.unlink(dest)
        else:
            _atomic_write_600(dest, old)
        if _run(restart_cmd) != 0:
            print("mtproto rollback restart also failed", file=sys.stderr)
        raise RuntimeError("mtproto restart failed; rolled back config")
    return "applied"


def main():
    panel_url = os.environ.get("VIREON_PANEL_URL", "http://127.0.0.1:18080")
    dest = os.environ.get("VIREON_MTPROTO_CONFIG", "telemt.toml")
    restart_cmd = os.environ.get("VIREON_MTPROTO_RESTART_CMD", "")
    stop_cmd = os.environ.get("VIREON_MTPROTO_STOP_CMD", "")
    with file_lock(dest):
        opener = make_opener(panel_url)
        try:
            enabled, text = fetch_mtproto_config(panel_url, opener)
            result = apply_mtproto_config(enabled, text, dest,
                                          restart_cmd, stop_cmd)
        except (ValueError, RuntimeError) as e:
            print(str(e), file=sys.stderr)
            return 1
    if result == "disabled":
        print("mtproto disabled; config removed, core stopped")
    elif result == "unchanged":
        print("mtproto config unchanged")
    else:
        print(f"mtproto config updated: {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
