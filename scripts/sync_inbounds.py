#!/usr/bin/env python3
"""Sync sing-box inbounds + WireGuard endpoint from the AZARAKHSH panel.

Root cause this prevents (2026-12-20): a sandbox sync script read
credentials straight from the panel SQLite DB and copied them into
singbox.json. Once DB secrets were encrypted at rest (`enc:v1:...`),
every TCP config (VLESS/VMess/Trojan/SS) failed auth while WireGuard
(public keys, not encrypted) kept working.

Rules enforced here:
- Config comes ONLY from `GET /api/inbounds/config?engine=singbox`,
  where the panel decrypts server-side. Never read the DB directly.
- If any `enc:` ciphertext appears anywhere in the fetched config or
  the merged result, abort without touching the live config.
- The panel is the source of truth for inbounds AND the WireGuard
  endpoint: panel inbounds replace same-tag host inbounds, and the
  panel WireGuard endpoint (peers = truly-active users only)
  replaces any host WireGuard endpoint/inbound — stale peers are
  never preserved. WG disabled in the panel (endpoints=[]) removes
  the host endpoint.
- Host-only inbounds (extra SS listeners, MTProto, ...) survive ONLY
  when their tag is explicitly allowlisted via
  VIREON_HOST_INBOUND_TAGS (comma-separated). Anything else that is
  not in the panel config is removed, so deleting/disabling an
  inbound in the panel actually deletes it on the host.
- The panel config is authoritative for log/outbounds/route/dns/
  experimental and every other top-level section: stale host
  sections never survive a sync. A leftover route.final pointing
  at a removed/block outbound, or a dns detour to a dead tag, is
  exactly the "config pings, no traffic" failure: the inbound
  handshake succeeds and every proxied byte/DNS lookup dies.
  The only host values carried over are allowlisted inbounds,
  non-WireGuard host endpoints, and a clash_api secret when the
  panel does not provide one.
- Hysteria2: when the panel config carries a hysteria2 inbound,
  its TLS cert/key are ensured (scripts/hysteria2_cert.py,
  persistent, SAN = the inbound SNI) BEFORE the sing-box check,
  and the cert fingerprint is verified against the panel
  pinned_ca256 (core-config metadata, or
  VIREON_HYSTERIA2_PINNED_CA256). A missing cert used to fail
  `sing-box check` for the WHOLE config, freezing every protocol
  on the stale host config; a pin mismatch now fails loudly
  before install instead of silently breaking QUIC clients.
- Whole sync runs under an flock (config path + ".lock") so two
  watchers cannot interleave fetch/merge/write.
- `sing-box check` is mandatory when a sing-box binary is present
  (VIREON_SINGBOX_BIN, PATH, /opt/vireon/sing-box); a failed check
  leaves the live config untouched. VIREON_SINGBOX_CHECK overrides
  with a custom command template ({config} placeholder).
- Atomic write, only when changed; restart via
  VIREON_SINGBOX_RESTART_CMD after a change, with rollback to the
  previous config + restart on failure.
- A changed config with an EMPTY restart/stop command logs a loud
  WARNING to stderr (all sync_*.py scripts share this): the file
  on disk changed but the running core keeps the old config/peers
  until restarted. Exit stays 0 on purpose: the host sync watcher
  that runs these scripts is not in this repo, so its loop
  semantics are unknown — a non-zero exit could kill a
  `set -e`-style watcher and stop every other sync, while the
  next poll is a no-op "unchanged" anyway. Loud stderr in the
  watcher log is the safe signal; set the *_RESTART_CMD /
  *_STOP_CMD env in the watcher to silence it for real.
- Old singbox.json backups next to the config (singbox.json.bak*,
  .backup*, timestamped copies, ...) are pruned to the newest 10
  (VIREON_SINGBOX_BACKUP_KEEP) on every successful sync, changed
  or not — a watcher backing up before each run otherwise leaves
  hundreds behind.

Auth: VIREON_PANEL_URL + either VIREON_SESSION_COOKIE, or
VIREON_PANEL_USERNAME + VIREON_PANEL_PASSWORD_FILE (login via API).
The account must be owner/admin: core config contains core secrets.
"""
import argparse
import contextlib
import copy
import hashlib
import fcntl
import http.cookiejar
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request

ENC_MARKERS = ("enc:v1:", "enc:")

CMD_TIMEOUT_DEFAULT = 25.0
CMD_TIMEOUT_MIN = 1.0
CMD_TIMEOUT_MAX = 300.0


def cmd_timeout_from_env(env=None):
    """VIREON_SYNC_CMD_TIMEOUT, hardened.

    A garbage value used to crash every sync script at import time
    (float() ValueError), 0/negative made every restart/check fail
    instantly, and an absurd value let one hung command hold the
    sync lock (nearly) forever. Invalid/non-finite -> default;
    finite values are clamped to [1, 300] seconds."""
    raw = (os.environ if env is None else env).get(
        "VIREON_SYNC_CMD_TIMEOUT", "")
    if raw is None or str(raw).strip() == "":
        return CMD_TIMEOUT_DEFAULT
    try:
        value = float(raw)
    except (TypeError, ValueError):
        print(f"WARNING: VIREON_SYNC_CMD_TIMEOUT={raw!r} is not a "
              f"number; using {CMD_TIMEOUT_DEFAULT:g}s", file=sys.stderr)
        return CMD_TIMEOUT_DEFAULT
    if not math.isfinite(value):
        print(f"WARNING: VIREON_SYNC_CMD_TIMEOUT={raw!r} is not "
              f"finite; using {CMD_TIMEOUT_DEFAULT:g}s", file=sys.stderr)
        return CMD_TIMEOUT_DEFAULT
    return min(max(value, CMD_TIMEOUT_MIN), CMD_TIMEOUT_MAX)


# Hard timeout for every sync subprocess: a hung restart/check must
# never hold the sync lock and freeze all later syncs.
CMD_TIMEOUT = cmd_timeout_from_env()


def assert_no_ciphertext(obj, where="config"):
    text = json.dumps(obj)
    for marker in ENC_MARKERS:
        if marker in text:
            raise ValueError(
                f"ciphertext ({marker}...) found in {where}; refusing to "
                "write sing-box config. Credentials must come decrypted "
                "from the panel API, never raw from the DB.")


@contextlib.contextmanager
def file_lock(path):
    """Exclusive advisory lock for the whole sync (fetch..restart)."""
    lock_path = path + ".lock"
    directory = os.path.dirname(os.path.abspath(lock_path))
    os.makedirs(directory, exist_ok=True)
    with open(lock_path, "w") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def atomic_write(path, text, mode=0o600):
    """Write text to path atomically (tmp in same dir + os.replace)
    with the given mode applied BEFORE the rename, so the live file
    never exists with looser permissions or half-written content.
    Rollback paths use this too: truncating the live file in place
    (open(path, "w")) leaves a corrupt config if the process dies
    mid-rollback."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory,
                               prefix="." + os.path.basename(path) + ".",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def repair_mode(path, mode=0o600):
    """Tighten an existing config file to `mode` when it is looser
    (e.g. written 644 by an older version / by hand). Returns True
    when the mode was changed. Content is untouched, so no core
    restart is needed for the repair."""
    try:
        current = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return False
    if current == mode:
        return False
    os.chmod(path, mode)
    return True


def disable_pending_path(dest):
    """Marker recording 'config removed for disable, but the stop
    command has not succeeded yet'. Without it a failed stop was
    unretryable: the conf was already gone, so the next poll saw
    'already disabled' and never re-ran the stop, leaving the
    sidecar serving revoked peers indefinitely."""
    return dest + ".disable-pending"


def mark_disable_pending(dest):
    atomic_write(disable_pending_path(dest), "stop pending\n", 0o600)


def clear_disable_pending(dest):
    try:
        os.unlink(disable_pending_path(dest))
    except OSError:
        pass


def load_existing_config(path):
    """Existing on-disk core config as a dict, {} when absent.

    A corrupt or non-object existing file must not wedge every
    future sync (json.load raised forever, so panel changes —
    including peer revocations — never landed): warn loudly and
    treat it as empty; the panel config replaces it wholesale on
    install (host-only allowlisted inbounds in a corrupt file are
    unrecoverable anyway)."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path) as fh:
            existing = json.load(fh)
    except (OSError, ValueError) as e:
        print(f"WARNING: existing config {path} is unreadable/corrupt "
              f"({type(e).__name__}); treating as empty and replacing "
              "it from the panel config", file=sys.stderr)
        return {}
    if not isinstance(existing, dict):
        print(f"WARNING: existing config {path} is not a JSON object; "
              "treating as empty and replacing it from the panel "
              "config", file=sys.stderr)
        return {}
    return existing


def _dict_list(value, where, strict):
    """value as a list of dicts. strict (panel config): raise on a
    wrong shape instead of crashing later with AttributeError or
    installing nonsense. Non-strict (existing host config): drop
    malformed entries so a hand-edited file cannot wedge sync."""
    if value is None:
        return []
    if not isinstance(value, list):
        if strict:
            raise ValueError(f"{where} must be a list")
        return []
    out = []
    for entry in value:
        if isinstance(entry, dict):
            out.append(entry)
        elif strict:
            raise ValueError(f"{where} entries must be objects")
    return out


def parse_allowlist(value):
    """VIREON_HOST_INBOUND_TAGS: comma/space separated tags."""
    if not value:
        return frozenset()
    return frozenset(t for t in value.replace(",", " ").split() if t)


def merge_config(panel_cfg, existing, host_allowlist=frozenset()):
    """Panel config is authoritative; only allowlisted host
    inbounds, non-WG host endpoints and a host clash secret are
    carried over. Stale host log/outbounds/route/dns/experimental
    (and any other top-level section) are dropped, never merged:
    a stale route.final/dns detour to a dead outbound tag gives
    ping-but-no-traffic on every protocol."""
    if not isinstance(panel_cfg, dict):
        raise ValueError("panel config must be a JSON object")
    assert_no_ciphertext(panel_cfg, "panel config")
    existing = existing if isinstance(existing, dict) else {}
    # Start from the PANEL config, not the host file.
    merged = copy.deepcopy(panel_cfg)
    # Shape: panel lists must be lists of objects (clear error,
    # not an AttributeError crash); malformed existing entries
    # are dropped so a hand-edited host file cannot wedge sync.
    panel_inbounds = _dict_list(merged.get("inbounds"),
                                "panel inbounds", strict=True)
    panel_tags = {ib.get("tag") for ib in panel_inbounds}
    kept = [copy.deepcopy(ib) for ib in _dict_list(
                existing.get("inbounds"), "existing inbounds",
                strict=False)
            if ib.get("tag") not in panel_tags
            and ib.get("tag") in host_allowlist
            # Legacy host WG inbound: the panel endpoint replaces it;
            # preserving it would keep stale peers alive.
            and ib.get("type") != "wireguard"]
    merged["inbounds"] = panel_inbounds + kept
    # Endpoints: panel WireGuard endpoint replaces any host WG
    # endpoint (stale peers must not survive a sync). Other host
    # endpoints (e.g. a manually managed Tailscale endpoint) are
    # kept unless the panel emits the same tag.
    panel_endpoints = _dict_list(merged.get("endpoints"),
                                 "panel endpoints", strict=True)
    panel_ep_tags = {ep.get("tag") for ep in panel_endpoints}
    kept_eps = [copy.deepcopy(ep) for ep in _dict_list(
                    existing.get("endpoints"), "existing endpoints",
                    strict=False)
                if ep.get("type") != "wireguard"
                and ep.get("tag") not in panel_ep_tags]
    endpoints = panel_endpoints + kept_eps
    if endpoints:
        merged["endpoints"] = endpoints
    else:
        merged.pop("endpoints", None)
    # experimental: panel clash_api/v2ray_api are authoritative
    # (stale host stats user/inbound lists must not survive); a
    # host clash secret fills in only when the panel has none.
    exp = copy.deepcopy(merged.get("experimental") or {})
    if not isinstance(exp, dict):
        raise ValueError("panel experimental must be an object")
    host_exp = existing.get("experimental")
    host_clash = (host_exp.get("clash_api")
                  if isinstance(host_exp, dict) else None)
    if not isinstance(host_clash, dict):
        host_clash = {}
    if host_clash.get("secret"):
        clash = exp.setdefault("clash_api", {})
        if not isinstance(clash, dict):
            raise ValueError("panel experimental.clash_api must be "
                             "an object")
        clash.setdefault("secret", host_clash["secret"])
    # Official sing-box release binaries lack with_v2ray_api; hosts
    # using them set VIREON_STRIP_V2RAY_API=1 so the check gate does
    # not reject the whole config (per-user stats then unavailable;
    # clash_api presence still works).
    if os.environ.get("VIREON_STRIP_V2RAY_API") == "1":
        exp.pop("v2ray_api", None)
    if exp:
        merged["experimental"] = exp
    else:
        merged.pop("experimental", None)
    validate_route_refs(merged)
    assert_no_ciphertext(merged, "merged config")
    # Empty-config guard: DB-error-as-empty panel state must not wipe
    # a working core. Refuse zero inbounds+endpoints over non-empty.
    if not merged.get("inbounds") and not merged.get("endpoints") and os.path.exists(config_path):
        try:
            old = json.load(open(config_path))
        except Exception:
            old = {}
        if old.get("inbounds") or old.get("endpoints"):
            raise ValueError("refusing empty core config over non-empty existing config (panel DB error?)")
    return merged


def validate_route_refs(cfg):
    """route.final / dns detours must reference an outbound or
    endpoint tag that exists in the same config. A dangling final
    is rejected here with a clear message instead of reaching
    the core as ping-but-no-traffic (or a check failure that
    freezes every protocol on the stale config)."""
    tags = {o.get("tag") for o in cfg.get("outbounds", [])}
    tags |= {e.get("tag") for e in cfg.get("endpoints", [])}
    final = (cfg.get("route") or {}).get("final")
    if final and final not in tags:
        raise ValueError(
            f"route.final {final!r} has no matching outbound/"
            f"endpoint tag {sorted(t for t in tags if t)}; "
            "refusing to install a config that cannot carry traffic")
    for server in (cfg.get("dns") or {}).get("servers", []):
        detour = server.get("detour")
        if detour and detour not in tags:
            raise ValueError(
                f"dns server {server.get('tag')!r} detour "
                f"{detour!r} has no matching outbound/endpoint tag")
    # Duplicate listen sockets within one protocol family would
    # fail the core bind for the second inbound. TCP and UDP may
    # share a number (SS tcp + WG udp, MTProto tcp + Hysteria2 udp).
    seen = {}
    for ib in cfg.get("inbounds", []):
        port = ib.get("listen_port")
        if not port:
            continue
        family = "udp" if ib.get("type") in ("hysteria2",) else "tcp"
        key = (family, port)
        if key in seen:
            raise ValueError(
                f"inbounds {seen[key]!r} and {ib.get('tag')!r} both "
                f"listen on {family}/{port}; the core cannot bind both")
        seen[key] = ib.get("tag")
    for ep in cfg.get("endpoints", []):
        if ep.get("type") != "wireguard":
            continue
        key = ("udp", ep.get("listen_port"))
        if key[1] and key in seen:
            raise ValueError(
                f"wireguard endpoint and inbound {seen[key]!r} both "
                f"listen on udp/{key[1]}; set distinct UDP ports "
                "(hysteria2/wireguard/amneziawg cannot share)")
        if key[1]:
            seen[key] = ep.get("tag")


def ensure_hysteria2_cert(cfg, meta=None):
    """Ensure the Hysteria2 core cert/key exist and match the
    panel pin. Returns the cert fingerprint, or None when the
    config has no hysteria2 inbound. `meta` is the panel
    core-config "hysteria2" metadata (sni/cert_path/key_path/
    pinned_ca256); env VIREON_HYSTERIA2_SNI /
    VIREON_HYSTERIA2_PINNED_CA256 override/fill gaps. Raises
    before install on any mismatch so the live config (and every
    other protocol) is never frozen by a missing cert at the
    sing-box check gate, and a regenerated cert never silently
    invalidates the pin in imported links."""
    meta = meta or {}
    for ib in cfg.get("inbounds", []):
        if ib.get("type") != "hysteria2":
            continue
        tls = ib.get("tls") or {}
        cert = tls.get("certificate_path") or meta.get("cert_path") or ""
        key = tls.get("key_path") or meta.get("key_path") or ""
        sni = (os.environ.get("VIREON_HYSTERIA2_SNI")
               or tls.get("server_name") or meta.get("sni") or "")
        pin = (os.environ.get("VIREON_HYSTERIA2_PINNED_CA256")
               or meta.get("pinned_ca256") or "").strip().lower()
        if not cert or not key:
            raise ValueError(
                "hysteria2 inbound has no tls certificate_path/"
                "key_path; set cert_path/key_path in the panel "
                "Hysteria2 settings")
        if not sni:
            raise ValueError(
                "hysteria2 SNI is empty: the core cert cannot be "
                "minted/verified without the cert name; set the "
                "Hysteria2 sni in the panel (host stays the IP)")
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import hysteria2_cert
        fingerprint = hysteria2_cert.ensure_cert(sni, cert, key)
        if pin and pin != fingerprint:
            raise ValueError(
                "hysteria2 cert fingerprint does not match the "
                "panel pinned_ca256; clients with the pin would "
                "reject the core. Update pinned_ca256 in the panel "
                f"to {fingerprint} (or restore the pinned cert) "
                "and re-sync; live config left untouched")
        if not pin:
            print(
                "WARNING: hysteria2 pinned_ca256 is not set in the "
                f"panel; core cert fingerprint is {fingerprint}. "
                "Set it in the panel Hysteria2 settings or Xray "
                "clients will block the self-signed node.",
                file=sys.stderr)
        return fingerprint
    return None


def fetch_panel_payload(panel_url, opener):
    """Fetch (config, hysteria2_meta) from the panel core-config API.

    The response wraps the sing-box config as {"config": {...},
    "hysteria2": {...}|null, ...}; the hysteria2 metadata (sni,
    cert/key paths, pinned_ca256) must reach ensure_hysteria2_cert
    or a missing/mismatched cert freezes every protocol at the
    sing-box check gate. A bare config object (no wrapper) is also
    accepted, with empty metadata. Regression: _main_locked called
    this function before it existed, so every sync crashed with
    NameError and sing-box never started (configs: no ping)."""
    url = panel_url.rstrip("/") + "/api/inbounds/config?engine=singbox"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    cfg = (data.get("config") or data) if isinstance(data, dict) else None
    if not isinstance(cfg, dict) or "inbounds" not in cfg:
        raise ValueError(f"unexpected panel config response from {url}")
    _dict_list(cfg.get("inbounds"), "panel inbounds", strict=True)
    _dict_list(cfg.get("endpoints"), "panel endpoints", strict=True)
    assert_no_ciphertext(cfg, "panel config")
    hy2_meta = data.get("hysteria2") if isinstance(data, dict) else None
    if not isinstance(hy2_meta, dict):
        hy2_meta = {}
    return cfg, hy2_meta


def fetch_panel_config(panel_url, opener):
    """Config only (compat for callers that do not need metadata)."""
    cfg, _hy2_meta = fetch_panel_payload(panel_url, opener)
    return cfg


def make_opener(panel_url):
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    cookie = os.environ.get("VIREON_SESSION_COOKIE", "")
    if cookie:
        csrf = hashlib.sha256(f"csrf:{cookie}".encode()).hexdigest()
        opener.addheaders = [("Cookie", f"vireon_session={cookie}"),
                             ("x-csrf-token", csrf)]
        return opener
    username = os.environ.get("VIREON_PANEL_USERNAME", "")
    pw_file = os.environ.get("VIREON_PANEL_PASSWORD_FILE", "")
    if username and pw_file:
        with open(pw_file) as fh:
            password = fh.read().strip()
        req = urllib.request.Request(
            panel_url.rstrip("/") + "/api/auth/login",
            data=json.dumps({"username": username,
                             "password": password}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with opener.open(req, timeout=30) as resp:
            data = json.loads(resp.read() or b"{}")
        # Writes (sync-status report) need the CSRF header.
        csrf = data.get("csrf_token") or ""
        if csrf:
            opener.addheaders = [("x-csrf-token", csrf)]
        return opener
    raise SystemExit(
        "set VIREON_SESSION_COOKIE or VIREON_PANEL_USERNAME + "
        "VIREON_PANEL_PASSWORD_FILE")


def find_singbox_bin(explicit=""):
    """sing-box binary for the mandatory check gate. An explicitly
    configured binary that is missing is an error (the operator asked
    for the gate); otherwise PATH, then the usual install spots."""
    if explicit:
        if os.access(explicit, os.X_OK):
            return explicit
        raise ValueError(
            f"VIREON_SINGBOX_BIN={explicit} is not executable; "
            "refusing to sync without the sing-box check gate")
    found = shutil.which("sing-box")
    if found:
        return found
    for candidate in ("/opt/vireon/sing-box", "/usr/local/bin/sing-box"):
        if os.access(candidate, os.X_OK):
            return candidate
    return ""


def probe_core_version(singbox_bin):
    """First line of `sing-box version`, for per-core version display
    in the panel. Best-effort: "" when unknown (panel then shows
    'not reported', never a guessed version)."""
    if not singbox_bin:
        return ""
    try:
        out = subprocess.run([singbox_bin, "version"],
                             capture_output=True, text=True,
                             timeout=min(CMD_TIMEOUT, 10))
        first = (out.stdout or out.stderr or "").strip().splitlines()
        return first[0].strip()[:80] if first else ""
    except Exception:
        return ""


def run_cmd(cmd):
    if not cmd or not cmd.strip():
        return
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=CMD_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"command timed out after {CMD_TIMEOUT:g}s: {cmd}")
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {cmd}\n"
            f"{(proc.stderr or proc.stdout).strip()[:500]}")


def warn_missing_cmd(env_name, action, detail):
    """Loud stderr warning: config changed/removed on disk but no
    restart/stop command is configured, so the running core keeps
    the old config (stale peers/secrets included) until restarted
    by hand. Shared by every sync_*.py script. Deliberately NOT a
    non-zero exit: the host sync watcher is not in this repo and
    a `set -e`-style loop would die and stop all other syncs;
    the next poll reports "unchanged" either way."""
    print(
        f"WARNING: {detail}, but {env_name} is empty: no {action} "
        f"command ran, so the running core still uses the OLD "
        f"config. Set {env_name} in the sync watcher (or restart "
        f"the core manually) — until then this change is NOT live.",
        file=sys.stderr)


def _is_config_backup(name, base):
    """Backup-copy filename for config `base`: singbox.json.bak,
    .bak-<ts>, .backup, .old, .orig, .<timestamp>, bak-singbox.json
    and friends. Never the config itself, its .lock or .tmp files."""
    if name == base or name in (base + ".lock",):
        return False
    if name.endswith(".tmp"):
        return False
    esc = re.escape(base)
    return bool(
        re.match(rf"^{esc}\.(bak|backup|old|orig)([._-].*)?$", name)
        or re.match(rf"^{esc}[-_](bak|backup)([._-].*)?$", name)
        or re.match(rf"^(bak|backup)[-_]{esc}([._-].*)?$", name)
        or re.match(rf"^{esc}\.\d{{8,}}([._-].*)?$", name))


def prune_config_backups(config_path, keep=10):
    """Delete all but the newest `keep` backups of the config in
    its directory. Returns how many were removed. Only regular
    files matching the backup naming above; symlinks, the config
    itself and unrelated files are never touched."""
    if keep is None or keep < 0:
        keep = 10
    directory = os.path.dirname(os.path.abspath(config_path))
    base = os.path.basename(config_path)
    try:
        names = os.listdir(directory)
    except OSError:
        return 0
    backups = []
    for name in names:
        if not _is_config_backup(name, base):
            continue
        path = os.path.join(directory, name)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            backups.append((os.stat(path).st_mtime, name, path))
        except OSError:
            continue
    backups.sort(key=lambda item: (item[0], item[1]), reverse=True)
    removed = 0
    for _mtime, _name, path in backups[keep:]:
        try:
            os.unlink(path)
            removed += 1
        except OSError:
            pass
    if removed:
        print(f"pruned {removed} old {base} backup(s), "
              f"keeping newest {keep}", file=sys.stderr)
    return removed


def _atomic_write(path, text):
    # singbox.json carries core secrets (WG private key, user
    # credentials): always mode 600, including rollback restores.
    atomic_write(path, text, 0o600)


def install_config(merged, config_path, check_cmd="", singbox_bin="",
                   restart_cmd="", backup_keep=10, hysteria2_meta=None):
    """Check-gate + atomically install merged config; restart on
    change with rollback (restore + restart) on failure.
    Returns 'unchanged' or 'applied'. A change with an empty
    restart_cmd warns loudly (see warn_missing_cmd); old config
    backups are pruned to the newest `backup_keep` either way.
    The installed file is mode 600 (core secrets); an unchanged
    file with a looser mode is tightened in place."""
    if not isinstance(merged, dict):
        raise ValueError("merged config must be a JSON object")
    _dict_list(merged.get("inbounds"), "merged inbounds", strict=True)
    _dict_list(merged.get("endpoints"), "merged endpoints", strict=True)
    assert_no_ciphertext(merged, "merged config")
    # Empty-config guard: DB-error-as-empty panel state must not wipe
    # a working core. Refuse zero inbounds+endpoints over non-empty.
    if not merged.get("inbounds") and not merged.get("endpoints") and os.path.exists(config_path):
        try:
            old = json.load(open(config_path))
        except Exception:
            old = {}
        if old.get("inbounds") or old.get("endpoints"):
            raise ValueError("refusing empty core config over non-empty existing config (panel DB error?)")
    # Mint/verify the Hysteria2 cert before the check gate: a
    # missing cert must never fail `sing-box check` for the whole
    # config and freeze every protocol on the stale host file.
    # The fingerprint is stashed for the sync-status report.
    install_config.hysteria2_pin = ensure_hysteria2_cert(
        merged, hysteria2_meta)
    old_text = None
    old_cfg = None
    if os.path.exists(config_path):
        with open(config_path) as fh:
            old_text = fh.read()
        try:
            old_cfg = json.loads(old_text)
        except ValueError:
            old_cfg = None
    if old_cfg != merged and isinstance(old_cfg, dict):
        # A previous poll may have stripped experimental.v2ray_api
        # (official sing-box without with_v2ray_api). The panel keeps
        # sending it, so without this the stripped file never equals
        # the merged config and EVERY poll re-applies + restarts the
        # core. Treat equal-after-strip as unchanged (v2ray_api is
        # re-added on the next real config change if supported).
        exp = merged.get("experimental") or {}
        if "v2ray_api" in exp:
            stripped = dict(merged)
            exp = {k: v for k, v in exp.items() if k != "v2ray_api"}
            if exp:
                stripped["experimental"] = exp
            else:
                stripped.pop("experimental", None)
            if old_cfg == stripped:
                merged.clear()
                merged.update(stripped)
    if old_cfg == merged:
        repair_mode(config_path, 0o600)
        prune_config_backups(config_path, backup_keep)
        return "unchanged"
    rendered = json.dumps(merged, indent=2) + "\n"
    directory = os.path.dirname(os.path.abspath(config_path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        if check_cmd:
            run_cmd(check_cmd.replace("{config}", tmp))
        elif singbox_bin:
            # Mandatory when the binary is present: validate the exact
            # file that will go live, never install an unchecked core
            # config over a working one.
            proc = subprocess.run([singbox_bin, "check", "-c", tmp],
                                  capture_output=True, text=True, timeout=CMD_TIMEOUT)
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()
                # Capability auto-detect: official sing-box binaries
                # lack with_v2ray_api. Instead of failing EVERY
                # protocol's sync (or requiring a manual env flag),
                # strip experimental.v2ray_api once and re-check.
                # Per-user v2ray stats are then unavailable (honest
                # limit); clash_api presence still works. A custom
                # build with the tag never reaches this branch.
                exp = merged.get("experimental") or {}
                if "v2ray" in err.lower() and "v2ray_api" in exp:
                    exp.pop("v2ray_api", None)
                    if exp:
                        merged["experimental"] = exp
                    else:
                        merged.pop("experimental", None)
                    print("WARNING: sing-box binary lacks "
                          "with_v2ray_api; stripped "
                          "experimental.v2ray_api (per-user v2ray "
                          "stats unavailable)", file=sys.stderr)
                    with open(tmp, "w") as fh:
                        fh.write(json.dumps(merged, indent=2) + "\n")
                    proc = subprocess.run(
                        [singbox_bin, "check", "-c", tmp],
                        capture_output=True, text=True,
                        timeout=CMD_TIMEOUT)
                    err = (proc.stderr or proc.stdout).strip()
                if proc.returncode != 0:
                    raise RuntimeError(
                        f"sing-box check failed ({proc.returncode}): "
                        f"{err[:500]}")
        os.replace(tmp, config_path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    try:
        run_cmd(restart_cmd)
    except BaseException:
        # Roll back to the previous config and restart on it, so the
        # core is never left running (or down) on a config the panel
        # sync could not bring up.
        if old_text is None:
            if os.path.exists(config_path):
                os.unlink(config_path)
        else:
            _atomic_write(config_path, old_text)
        try:
            run_cmd(restart_cmd)
        except Exception as rollback_err:
            print(f"rollback restart also failed: {rollback_err}",
                  file=sys.stderr)
        raise
    if not restart_cmd or not restart_cmd.strip():
        warn_missing_cmd(
            "VIREON_SINGBOX_RESTART_CMD", "restart",
            f"sing-box config {config_path} changed on disk")
    prune_config_backups(config_path, backup_keep)
    return "applied"


def report_sync_status(panel_url, opener, status, error="",
                       config_path="", capability="",
                       restart_cmd_empty=False, core_version="",
                       hysteria2_pin=""):
    """Best-effort POST /api/sync-status so failures are visible in
    the panel diagnostics, not only in watcher logs. Never raises:
    reporting must not break the sync itself. CSRF: login response
    token is not kept by make_opener, so fetch it via /api/auth/me
    is not available; the panel accepts the session cookie + the
    x-csrf-token from a fresh login when password auth is used.
    Here we simply try and ignore failures."""
    try:
        config_hash = ""
        if config_path and os.path.exists(config_path):
            with open(config_path, "rb") as fh:
                config_hash = hashlib.sha256(fh.read()).hexdigest()
        body = json.dumps({
            "engine": "singbox", "status": status,
            "error": str(error)[:500], "config_hash": config_hash,
            "capability": capability,
            "core_version": str(core_version)[:80],
            "restart_cmd_empty": bool(restart_cmd_empty),
            "hysteria2_pin": hysteria2_pin or "",
        }).encode()
        req = urllib.request.Request(
            panel_url.rstrip("/") + "/api/sync-status", data=body,
            headers={"Content-Type": "application/json"}, method="POST")
        with opener.open(req, timeout=10) as resp:
            resp.read()
    except Exception:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--panel-url",
                    default=os.environ.get("VIREON_PANEL_URL",
                                           "http://127.0.0.1:18080"))
    ap.add_argument("--config", default=os.environ.get(
        "VIREON_SINGBOX_CONFIG", "singbox.json"))
    ap.add_argument("--check-cmd", default=os.environ.get(
        "VIREON_SINGBOX_CHECK", ""),
        help="custom check command template, e.g. "
             "'sing-box check -c {config}'; overrides the binary gate")
    ap.add_argument("--singbox-bin", default=os.environ.get(
        "VIREON_SINGBOX_BIN", ""),
        help="sing-box binary for the mandatory check gate "
             "(default: PATH, then /opt/vireon/sing-box)")
    ap.add_argument("--restart-cmd", default=os.environ.get(
        "VIREON_SINGBOX_RESTART_CMD", ""),
        help="restart command run after a config change, "
             "e.g. 'systemctl restart vireon-singbox'")
    ap.add_argument("--host-inbound-tags", default=os.environ.get(
        "VIREON_HOST_INBOUND_TAGS", ""),
        help="comma-separated host-only inbound tags to preserve; "
             "all other non-panel inbounds are removed")
    try:
        backup_keep_default = int(
            os.environ.get("VIREON_SINGBOX_BACKUP_KEEP", "10"))
    except ValueError:
        backup_keep_default = 10
    ap.add_argument("--backup-keep", type=int,
        default=backup_keep_default,
        help="old singbox.json backups to keep (newest N, "
             "default 10; older ones are pruned each sync)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    opener = make_opener(args.panel_url)
    try:
        return _main_locked(args, opener)
    except Exception as exc:
        status = "timeout" if "timed out" in str(exc) else "error"
        report_sync_status(args.panel_url, opener, status, exc,
                           args.config,
                           restart_cmd_empty=not args.restart_cmd.strip())
        raise


def _main_locked(args, opener):
    with file_lock(args.config):
        panel_cfg, hy2_meta = fetch_panel_payload(
            args.panel_url, opener)
        # Corrupt/non-object existing file: warn + replace from the
        # panel instead of wedging every future sync on json.load.
        existing = load_existing_config(args.config)
        merged = merge_config(panel_cfg, existing,
                              parse_allowlist(args.host_inbound_tags))
        if args.dry_run:
            print(json.dumps(merged, indent=2))
            return 0
        singbox_bin = "" if args.check_cmd else find_singbox_bin(
            args.singbox_bin)
        result = install_config(merged, args.config, args.check_cmd,
                                singbox_bin, args.restart_cmd,
                                backup_keep=args.backup_keep,
                                hysteria2_meta=hy2_meta)
    capability = ("v2ray_api" if "v2ray_api" in
                  (merged.get("experimental") or {})
                  else "no_v2ray_api")
    try:
        core_version = probe_core_version(
            find_singbox_bin(args.singbox_bin))
    except Exception:
        core_version = ""
    report_sync_status(args.panel_url, opener, result, "",
                       args.config, capability,
                       restart_cmd_empty=(
                           result == "applied"
                           and not args.restart_cmd.strip()),
                       core_version=core_version,
                       hysteria2_pin=getattr(
                           install_config, "hysteria2_pin", "") or "")
    print(f"{result} {args.config}: {len(merged['inbounds'])} inbounds, "
          f"{len(merged.get('endpoints', []))} endpoints")
    return 0


if __name__ == "__main__":
    sys.exit(main())
