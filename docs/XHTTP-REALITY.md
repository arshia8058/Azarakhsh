# VLESS XHTTP + Reality
- CDN (Arvan): VLESS/VMess/Trojan WS and VLESS XHTTP, edge IP:443, SNI/Host=cdn_domain, XHTTP mode=packet-up (CDN buffers streaming bodies).
- Direct XHTTP: inbound extra xhttp_mode stream-one/stream-up/packet-up/auto; settings xhttp_direct_mode is the panel default shown in Settings.
- Reality: direct allocated port only (cannot traverse HTTP CDN), VLESS TCP + xtls-rprx-vision, keys/short-id auto-generated when empty, dest/SNI configurable (default www.microsoft.com:443). Served by Xray sidecar (sync_xray.py accepts xhttp + reality).
- Limits: Reality needs a reachable direct port; on filtered Altare ports it may not connect from Iran. XHTTP excluded from Clash/sing-box formats (no transport support), present in base64/URI. No phone/speed proof until real download/upload test.
