#!/usr/bin/env python3
"""Sync the telemt MTProto configs from the panel API.

MTProto in AZARAKHSH is served by telemt, not mtg: mtg v2 removed
sponsored-channel (adtag) support. Transport mode is automatic:
middle-proxy only while a sponsor adtag is active (the ME hop is
required to present it but costs latency/throughput), direct-DC
otherwise for speed. While a sponsor is active the panel emits TWO
instances behind the same public front port, split by FakeTLS SNI
in nginx stream: sponsor (telemt.toml, middle-proxy) and direct
(telemt-direct.toml, direct-DC, own SNI + loopback port, no ad
tags) for non-sponsor users. No sponsor active -> direct config is
null and this script removes/stops the direct instance. The panel
is the single source of truth:

  GET /api/protocols/mtproto/server-config
      -> {mtproto_enabled, telemt_config_toml,
          telemt_direct_config_toml, config{...}}

Host contract: the sponsor config carries the PUBLIC port_mtproto;
a host wrapper may rewrite that port to the loopback core port
(e.g. front 25235 -> 127.0.0.1:10004) before starting telemt, as
before. The direct config already carries its loopback listen port
(proto_mtproto_direct_port, default 10005) and must NOT be rewritten
to the sponsor port; nginx maps the direct SNI to it.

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

When MTProto is disabled in the panel both configs are removed and
both cores stopped, so a stale config never keeps revoked secrets
connecting. Restart/stop commands are per instance:
VIREON_MTPROTO_RESTART_CMD/STOP_CMD (sponsor) and
VIREON_MTPROTO_DIRECT_RESTART_CMD/STOP_CMD (direct, falling back to
the sponsor commands when unset — a wrapper that restarts both
cores can set only the sponsor pair). A change/removal with an
empty effective command logs a loud stderr WARNING and still exits
0 (watcher loop semantics unknown; see sync_inbounds.py) — the
running core keeps the old secrets until restarted.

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
from sync_inbounds import (cmd_timeout_from_env, file_lock,  # noqa: E402
                           make_opener, warn_missing_cmd)

# Hard timeout for every sync subprocess: a hung restart/check must
# never hold the sync lock and freeze all later syncs. Hardened
# parsing (garbage/0/huge env) lives in sync_inbounds.
CMD_TIMEOUT = cmd_timeout_from_env()

_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_USER_LINE = re.compile(r'^([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"\s*$')


def fetch_mtproto_configs(panel_url, opener):
    """Return (enabled, sponsor_text, direct_text_or_None).
    Raises ValueError on enc: ciphertext in either config."""
    url = panel_url.rstrip("/") + "/api/protocols/mtproto/server-config"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    text = data.get("telemt_config_toml") or cfg.get("telemt_config_toml") or ""
    direct = data.get("telemt_direct_config_toml")
    if direct is None:
        direct = cfg.get("telemt_direct_config_toml")
    if direct is not None and not isinstance(direct, str):
        raise ValueError("telemt_direct_config_toml must be text or null")
    if direct == "":
        direct = None
    for label, body in (("mtproto", text), ("mtproto direct", direct or "")):
        if "enc:" in body:
            raise ValueError(
                f"ciphertext (enc:) in {label} config; aborting")
    return bool(data.get("mtproto_enabled", True)), text, direct


def fetch_mtproto_config(panel_url, opener):
    """Backward-compat wrapper: (enabled, sponsor_text)."""
    enabled, text, _direct = fetch_mtproto_configs(panel_url, opener)
    return enabled, text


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


def _config_field(text, pattern):
    m = re.search(pattern, text)
    return m.group(1) if m else None


def validate_mtproto_config(text, kind=None):
    """Shape-check the telemt TOML; return the secret-group count.
    kind="direct": must be direct-DC with no ad tags (the split
    instance exists to avoid the ME hop). kind="sponsor" with a
    direct sibling is checked by validate_mtproto_pair."""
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
    if kind == "direct" and not direct:
        raise ValueError("telemt direct instance must use "
                         "use_middle_proxy = false")
    return len(users)


def validate_mtproto_pair(sponsor_text, direct_text):
    """Cross-check the split pair: sponsor middle-proxy, direct
    direct-DC, distinct listen ports, FakeTLS SNIs and API ports
    (nginx splits by SNI; a collision routes users to the wrong
    core or fails to bind)."""
    validate_mtproto_config(sponsor_text, kind="sponsor")
    if direct_text is None:
        return
    if "use_middle_proxy = true" not in sponsor_text:
        raise ValueError("telemt sponsor instance must use "
                         "use_middle_proxy = true while a direct "
                         "instance exists (sponsor active)")
    validate_mtproto_config(direct_text, kind="direct")
    for label, pattern in (
            ("listen port", r'(?m)^port\s*=\s*(\d+)\s*$'),
            ("tls_domain", r'(?m)^tls_domain\s*=\s*"([^"]*)"'),
            ("api listen", r'(?m)^listen\s*=\s*"([^"]*)"')):
        a = _config_field(sponsor_text, pattern)
        b = _config_field(direct_text, pattern)
        if a is not None and b is not None and a.lower() == b.lower():
            raise ValueError(
                f"telemt sponsor/direct {label} collide: {a}")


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


def _read(dest):
    if os.path.exists(dest):
        with open(dest) as f:
            return f.read()
    return None


def _restore(dest, old):
    if old is None:
        if os.path.exists(dest):
            os.unlink(dest)
    else:
        _atomic_write_600(dest, old)


def _stop_one(dest, stop_cmd, restart_cmd, env_names, label):
    """Remove config + stop core. Returns True if a file existed."""
    if _read(dest) is None:
        return False
    os.unlink(dest)
    cmd = stop_cmd or restart_cmd
    if not cmd or not cmd.strip():
        warn_missing_cmd(env_names, "stop",
                         f"{label} config removed from disk")
    elif _run(cmd) != 0 and stop_cmd:
        raise RuntimeError(f"{label} stop command failed after "
                           "removing config")
    return True


def apply_mtproto_configs(enabled, sponsor_text, direct_text, dest,
                          direct_dest, restart_cmd="", stop_cmd="",
                          direct_restart_cmd="", direct_stop_cmd=""):
    """Install/remove both instance configs.
    Returns (sponsor_result, direct_result), each 'unchanged',
    'applied' or 'disabled'. Direct commands fall back to the
    sponsor pair when unset. On restart failure both files roll
    back to their previous contents and both cores restart."""
    # Fallback chain: direct-specific env, else sponsor env (a
    # wrapper restarting both cores sets only the sponsor pair).
    d_restart = direct_restart_cmd or restart_cmd
    d_stop = direct_stop_cmd or stop_cmd
    if not enabled:
        sponsor = "disabled" if _stop_one(
            dest, stop_cmd, restart_cmd,
            "VIREON_MTPROTO_STOP_CMD (or VIREON_MTPROTO_RESTART_CMD)",
            "MTProto") else "disabled"
        _stop_one(direct_dest, d_stop, d_restart,
                  "VIREON_MTPROTO_DIRECT_STOP_CMD "
                  "(or VIREON_MTPROTO_DIRECT_RESTART_CMD / "
                  "VIREON_MTPROTO_STOP_CMD)", "MTProto direct")
        return sponsor, "disabled"
    validate_mtproto_pair(sponsor_text, direct_text)
    old_sponsor, old_direct = _read(dest), _read(direct_dest)
    sponsor_changed = old_sponsor != sponsor_text
    direct_changed = old_direct != direct_text
    if not sponsor_changed and not direct_changed:
        return "unchanged", "unchanged"
    # Write both first, then restart changed instances; any restart
    # failure rolls BOTH files back so the pair never half-applies.
    if sponsor_changed:
        _atomic_write_600(dest, sponsor_text)
    if direct_changed:
        if direct_text is None:
            if os.path.exists(direct_dest):
                os.unlink(direct_dest)
        else:
            _atomic_write_600(direct_dest, direct_text)
    failures = []
    if sponsor_changed and restart_cmd and _run(restart_cmd) != 0:
        failures.append("mtproto")
    if direct_changed:
        # Direct removed (sponsor went inactive): stop it; direct
        # written/changed: restart it.
        cmd = (d_stop or d_restart) if direct_text is None else d_restart
        if cmd and _run(cmd) != 0 and direct_text is not None:
            failures.append("mtproto direct")
    if failures:
        _restore(dest, old_sponsor)
        _restore(direct_dest, old_direct)
        for cmd in (restart_cmd, d_restart):
            if cmd and _run(cmd) != 0:
                print("mtproto rollback restart also failed",
                      file=sys.stderr)
        raise RuntimeError(
            f"{' + '.join(failures)} restart failed; rolled back configs")
    if sponsor_changed and (not restart_cmd or not restart_cmd.strip()):
        warn_missing_cmd("VIREON_MTPROTO_RESTART_CMD", "restart",
                         "MTProto config changed on disk")
    if direct_changed:
        cmd = (d_stop or d_restart) if direct_text is None else d_restart
        if not cmd or not cmd.strip():
            warn_missing_cmd(
                "VIREON_MTPROTO_DIRECT_RESTART_CMD "
                "(or VIREON_MTPROTO_RESTART_CMD)",
                "stop" if direct_text is None else "restart",
                "MTProto direct config changed on disk")
    return ("applied" if sponsor_changed else "unchanged",
            "applied" if direct_changed else "unchanged")


def apply_mtproto_config(enabled, text, dest, restart_cmd="",
                         stop_cmd=""):
    """Backward-compat single-instance wrapper (older callers/tests).
    Direct config path is derived next to dest and left untouched
    unless disabling, which also removes it."""
    direct_dest = os.path.join(os.path.dirname(os.path.abspath(dest)),
                               "telemt-direct.toml")
    if not enabled:
        result, _ = apply_mtproto_configs(
            False, "", None, dest, direct_dest, restart_cmd, stop_cmd)
        return result
    # Single-config callers predate the split: treat as sponsor-only
    # and keep any existing direct file as-is.
    old_direct = _read(direct_dest)
    result, _ = apply_mtproto_configs(
        True, text, old_direct, dest, direct_dest,
        restart_cmd, stop_cmd)
    return result


def main():
    panel_url = os.environ.get("VIREON_PANEL_URL", "http://127.0.0.1:18080")
    dest = os.environ.get("VIREON_MTPROTO_CONFIG", "telemt.toml")
    direct_dest = os.environ.get("VIREON_MTPROTO_DIRECT_CONFIG") or \
        os.path.join(os.path.dirname(os.path.abspath(dest)),
                     "telemt-direct.toml")
    restart_cmd = os.environ.get("VIREON_MTPROTO_RESTART_CMD", "")
    stop_cmd = os.environ.get("VIREON_MTPROTO_STOP_CMD", "")
    direct_restart_cmd = os.environ.get(
        "VIREON_MTPROTO_DIRECT_RESTART_CMD", "")
    direct_stop_cmd = os.environ.get("VIREON_MTPROTO_DIRECT_STOP_CMD", "")
    with file_lock(dest):
        opener = make_opener(panel_url)
        try:
            enabled, text, direct = fetch_mtproto_configs(
                panel_url, opener)
            sponsor, direct_result = apply_mtproto_configs(
                enabled, text, direct, dest, direct_dest,
                restart_cmd, stop_cmd,
                direct_restart_cmd, direct_stop_cmd)
        except (ValueError, RuntimeError) as e:
            print(str(e), file=sys.stderr)
            return 1
    if sponsor == "disabled":
        print("mtproto disabled; configs removed, cores stopped")
    else:
        print(f"mtproto sponsor config {sponsor}: {dest}")
        print(f"mtproto direct config {direct_result}: {direct_dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
