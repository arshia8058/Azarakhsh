#!/usr/bin/env python3
"""Persistent self-signed TLS cert for the gated Hysteria2 core.

Generates an EC P-256 cert with CN/SAN = --sni once, then reuses
it on every later run (regenerating would change the pin and
break every imported client). Prints ONLY the pinnedCA256
fingerprint line to stdout; key material is never printed.

Usage:
  hysteria2_cert.py --sni <hostname> \
      --cert /opt/vireon-test/tls/cert.pem \
      --key  /opt/vireon-test/tls/key.pem [--days 3650]

Then set in the panel (Hysteria2 card): cert_path, key_path,
sni, and pinned_ca256 to the printed fingerprint. The protocol
stays gated (links withheld) until a real phone test passes and
an admin ticks Verified.
"""
import argparse
import os
import re
import subprocess
import sys

HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


def fingerprint(cert_path):
    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout",
         "-fingerprint", "-sha256"],
        capture_output=True, text=True, check=True).stdout
    value = out.strip().split("=", 1)[-1].replace(":", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise RuntimeError("unexpected openssl fingerprint output")
    return value


def _cert_sans(cert_path):
    out = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout",
         "-ext", "subjectAltName"],
        capture_output=True, text=True).stdout
    return [v.strip().lower() for v in
            re.findall(r"DNS:([^,\s]+)", out)]


def _verify_existing(sni, cert_path, key_path):
    """Existing cert must match the requested SNI, be unexpired and
    pair with the key. Reusing a cert minted for another domain
    (stale host file after a move) leaves the pin correct but the
    SNI wrong, so clients reject the QUIC handshake while the UDP
    port still looks open. Never regenerate silently: the pin in
    imported links would change without anyone noticing."""
    sans = _cert_sans(cert_path)
    if sni.lower() not in sans:
        raise RuntimeError(
            f"existing cert {cert_path} SAN {sans or 'none'} does not "
            f"match hysteria2 SNI {sni}; refusing to reuse it "
            "(remove cert+key and update pinned_ca256 to re-mint)")
    proc = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout",
         "-checkend", "0"], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"existing cert {cert_path} is expired; refusing to "
            "reuse it (remove cert+key and update pinned_ca256)")
    cert_pub = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-pubkey"],
        capture_output=True, text=True, check=True).stdout
    key_pub = subprocess.run(
        ["openssl", "pkey", "-in", key_path, "-pubout"],
        capture_output=True, text=True, check=True).stdout
    if cert_pub.strip() != key_pub.strip():
        raise RuntimeError(
            "existing cert/key do not pair; refusing to reuse them "
            "(remove both and update pinned_ca256 to re-mint)")


def ensure_cert(sni, cert_path, key_path, days=3650):
    """Create the cert/key once; reuse when both already exist.
    Returns the pinnedCA256 fingerprint (64 lowercase hex)."""
    if not HOSTNAME.match(sni or "") or (sni or "").replace(".", "").isdigit():
        raise ValueError(f"invalid SNI hostname: {sni!r}")
    if not (1 <= days <= 36500):
        raise ValueError("days out of range (1..36500)")
    cert_exists = os.path.exists(cert_path)
    key_exists = os.path.exists(key_path)
    if cert_exists and key_exists:
        _verify_existing(sni, cert_path, key_path)
        return fingerprint(cert_path)  # persistent: never regenerate
    if cert_exists != key_exists:
        raise RuntimeError(
            "only one of cert/key exists; refusing to overwrite the "
            "existing half (remove both manually to start over)")
    for path in (cert_path, key_path):
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
    # Fixed argv, no shell. EC P-256: QUIC clients accept it and
    # it is fast on weak VPS CPUs.
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec",
         "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", key_path, "-out", cert_path,
         "-days", str(days), "-subj", f"/CN={sni}",
         "-addext", f"subjectAltName=DNS:{sni}"],
        capture_output=True, text=True, check=True)
    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o644)
    return fingerprint(cert_path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sni", required=True, help="cert CN/SAN hostname")
    ap.add_argument("--cert", required=True, help="cert PEM path")
    ap.add_argument("--key", required=True, help="key PEM path")
    ap.add_argument("--days", type=int, default=3650)
    args = ap.parse_args(argv)
    try:
        pin = ensure_cert(args.sni, args.cert, args.key, args.days)
    except (ValueError, RuntimeError, subprocess.CalledProcessError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    # Fingerprint only: no paths, no key material, nothing secret.
    print(f"pinnedCA256={pin}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
