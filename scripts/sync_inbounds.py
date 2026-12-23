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

Auth: VIREON_PANEL_URL + either VIREON_SESSION_COOKIE, or
VIREON_PANEL_USERNAME + VIREON_PANEL_PASSWORD_FILE (login via API).
The account must be owner/admin: core config contains core secrets.
"""
import argparse
import contextlib
import copy
import fcntl
import http.cookiejar
import json
import os
import shutil
import subprocess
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
        opener.addheaders = [("Cookie", f"vireon_session={cookie}")]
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
            resp.read()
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
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {cmd}\n"
            f"{(proc.stderr or proc.stdout).strip()[:500]}")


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
                   restart_cmd=""):
    """Check-gate + atomically install merged config; restart on
    change with rollback (restore + restart) on failure.
    Returns 'unchanged' or 'applied'."""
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
                                  capture_output=True, text=True)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"sing-box check failed ({proc.returncode}): "
                    f"{(proc.stderr or proc.stdout).strip()[:500]}")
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
    return "applied"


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
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    with file_lock(args.config):
        panel_cfg = fetch_panel_config(args.panel_url,
                                       make_opener(args.panel_url))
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
                                singbox_bin, args.restart_cmd)
    print(f"{result} {args.config}: {len(merged['inbounds'])} inbounds, "
          f"{len(merged.get('endpoints', []))} endpoints")
    return 0


if __name__ == "__main__":
    sys.exit(main())
