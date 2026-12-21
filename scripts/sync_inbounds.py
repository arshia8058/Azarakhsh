#!/usr/bin/env python3
"""Sync sing-box inbounds from the Vireon panel API.

Root cause this prevents (2026-12-20): a sandbox sync script read
credentials straight from the panel SQLite DB and copied them into
singbox.json. Once DB secrets were encrypted at rest (`enc:v1:...`),
every TCP config (VLESS/VMess/Trojan/SS) failed auth while WireGuard
(public keys, not encrypted) kept working.

Rules enforced here:
- Credentials come ONLY from `GET /api/inbounds/config?engine=singbox`,
  where the panel decrypts server-side. Never read the DB directly.
- If any `enc:` ciphertext appears anywhere in the fetched config or
  the merged result, abort without touching the live config.
- Inbounds that exist only on the host (WireGuard endpoint, MTProto,
  extra SS listeners) are preserved by tag; panel inbounds replace
  same-tag entries. Existing outbounds/route/dns/experimental blocks
  are preserved (panel clash/v2ray blocks fill gaps, host clash
  secret wins when the panel has none).
- Atomic write, only when changed; optional `sing-box check` gate.

Auth: VIREON_PANEL_URL + either VIREON_SESSION_COOKIE, or
VIREON_PANEL_USERNAME + VIREON_PANEL_PASSWORD_FILE (login via API).
"""
import argparse
import copy
import http.cookiejar
import json
import os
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


def merge_config(panel_cfg, existing):
    """Panel inbounds replace same-tag host inbounds; host-only
    inbounds (wireguard/mtproto/extra listeners) survive."""
    assert_no_ciphertext(panel_cfg, "panel config")
    merged = copy.deepcopy(existing) if existing else {}
    panel_inbounds = panel_cfg.get("inbounds", [])
    panel_tags = {ib.get("tag") for ib in panel_inbounds}
    kept = [ib for ib in merged.get("inbounds", [])
            if ib.get("tag") not in panel_tags]
    merged["inbounds"] = panel_inbounds + kept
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


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--panel-url",
                    default=os.environ.get("VIREON_PANEL_URL",
                                           "http://127.0.0.1:18080"))
    ap.add_argument("--config", default=os.environ.get(
        "VIREON_SINGBOX_CONFIG", "singbox.json"))
    ap.add_argument("--check-cmd", default=os.environ.get(
        "VIREON_SINGBOX_CHECK", ""),
        help="e.g. 'sing-box check -c {config}' run before install")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    panel_cfg = fetch_panel_config(args.panel_url,
                                   make_opener(args.panel_url))
    existing = {}
    if os.path.exists(args.config):
        with open(args.config) as fh:
            existing = json.load(fh)
    merged = merge_config(panel_cfg, existing)
    rendered = json.dumps(merged, indent=2) + "\n"
    if existing and json.dumps(existing, indent=2) + "\n" == rendered:
        print("unchanged")
        return 0
    if args.dry_run:
        print(rendered)
        return 0
    directory = os.path.dirname(os.path.abspath(args.config))
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(rendered)
        if args.check_cmd:
            cmd = args.check_cmd.replace("{config}", tmp)
            subprocess.run(cmd, shell=True, check=True)
        os.replace(tmp, args.config)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    print(f"updated {args.config}: {len(merged['inbounds'])} inbounds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
