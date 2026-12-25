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
import os
import re
import shutil
import subprocess

# Hard timeout for every sync subprocess: a hung restart/check must
# never hold the sync lock and freeze all later syncs.
CMD_TIMEOUT = float(os.environ.get("VIREON_SYNC_CMD_TIMEOUT", "25"))
import sys
import tempfile
import urllib.request

ENC_MARKERS = ("enc:v1:", "enc:")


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


def parse_allowlist(value):
    """VIREON_HOST_INBOUND_TAGS: comma/space separated tags."""
    if not value:
        return frozenset()
    return frozenset(t for t in value.replace(",", " ").split() if t)


def merge_config(panel_cfg, existing, host_allowlist=frozenset()):
    """Panel inbounds/endpoints replace host ones; host-only inbounds
    survive only when allowlisted; host WireGuard never survives."""
    assert_no_ciphertext(panel_cfg, "panel config")
    merged = copy.deepcopy(existing) if existing else {}
    panel_inbounds = panel_cfg.get("inbounds", [])
    panel_tags = {ib.get("tag") for ib in panel_inbounds}
    kept = [ib for ib in merged.get("inbounds", [])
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
    panel_endpoints = panel_cfg.get("endpoints") or []
    panel_ep_tags = {ep.get("tag") for ep in panel_endpoints}
    kept_eps = [ep for ep in merged.get("endpoints", [])
                if ep.get("type") != "wireguard"
                and ep.get("tag") not in panel_ep_tags]
    endpoints = panel_endpoints + kept_eps
    if endpoints:
        merged["endpoints"] = endpoints
    else:
        merged.pop("endpoints", None)
    for key in ("log", "outbounds", "route", "dns"):
        if key not in merged and key in panel_cfg:
            merged[key] = panel_cfg[key]
    # experimental: panel provides clash_api/v2ray_api; host values
    # (e.g. clash secret file wiring) win per sub-key.
    exp = copy.deepcopy(panel_cfg.get("experimental", {}))
    for k, v in (merged.get("experimental") or {}).items():
        if isinstance(v, dict) and isinstance(exp.get(k), dict):
            merged_exp = {**exp[k], **v}
            exp[k] = merged_exp
        else:
            exp[k] = v
    # Official sing-box release binaries lack with_v2ray_api; hosts
    # using them set VIREON_STRIP_V2RAY_API=1 so the check gate does
    # not reject the whole config (per-user stats then unavailable;
    # clash_api presence still works).
    if os.environ.get("VIREON_STRIP_V2RAY_API") == "1":
        exp.pop("v2ray_api", None)
    if exp:
        merged["experimental"] = exp
    assert_no_ciphertext(merged, "merged config")
    return merged


def fetch_panel_config(panel_url, opener):
    url = panel_url.rstrip("/") + "/api/inbounds/config?engine=singbox"
    with opener.open(url, timeout=30) as resp:
        data = json.load(resp)
    cfg = data.get("config") or data
    if not isinstance(cfg, dict) or "inbounds" not in cfg:
        raise ValueError(f"unexpected panel config response from {url}")
    assert_no_ciphertext(cfg, "panel config")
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


def run_cmd(cmd):
    if not cmd or not cmd.strip():
        return
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=CMD_TIMEOUT)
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
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def install_config(merged, config_path, check_cmd="", singbox_bin="",
                   restart_cmd="", backup_keep=10):
    """Check-gate + atomically install merged config; restart on
    change with rollback (restore + restart) on failure.
    Returns 'unchanged' or 'applied'. A change with an empty
    restart_cmd warns loudly (see warn_missing_cmd); old config
    backups are pruned to the newest `backup_keep` either way."""
    assert_no_ciphertext(merged, "merged config")
    old_text = None
    old_cfg = None
    if os.path.exists(config_path):
        with open(config_path) as fh:
            old_text = fh.read()
        try:
            old_cfg = json.loads(old_text)
        except ValueError:
            old_cfg = None
    if old_cfg == merged:
        prune_config_backups(config_path, backup_keep)
        return "unchanged"
    rendered = json.dumps(merged, indent=2) + "\n"
    directory = os.path.dirname(os.path.abspath(config_path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(rendered)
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
                       restart_cmd_empty=False):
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
            "restart_cmd_empty": bool(restart_cmd_empty),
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
        panel_cfg = fetch_panel_config(args.panel_url, opener)
        existing = {}
        if os.path.exists(args.config):
            with open(args.config) as fh:
                existing = json.load(fh)
        merged = merge_config(panel_cfg, existing,
                              parse_allowlist(args.host_inbound_tags))
        if args.dry_run:
            print(json.dumps(merged, indent=2))
            return 0
        singbox_bin = "" if args.check_cmd else find_singbox_bin(
            args.singbox_bin)
        result = install_config(merged, args.config, args.check_cmd,
                                singbox_bin, args.restart_cmd,
                                backup_keep=args.backup_keep)
    capability = ("v2ray_api" if "v2ray_api" in
                  (merged.get("experimental") or {})
                  else "no_v2ray_api")
    report_sync_status(args.panel_url, opener, result, "",
                       args.config, capability,
                       restart_cmd_empty=(
                           result == "applied"
                           and not args.restart_cmd.strip()))
    print(f"{result} {args.config}: {len(merged['inbounds'])} inbounds, "
          f"{len(merged.get('endpoints', []))} endpoints")
    return 0


if __name__ == "__main__":
    sys.exit(main())
