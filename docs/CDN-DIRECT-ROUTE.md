# Connection Route: CDN / Direct / All
Per-user `connection_route` (migration 0014, default `all`) filters every
subscription format (base64/HTML+QR/clash/sing-box/JSON all derive from
`build_links`).
- CDN: WS+TLS inbounds only, dial `cdn_edge_ips:443`, SNI/Host=`cdn_domain`,
  remark prefix `CDNarvan`. Set both in Settings API (`cdn_domain`,
  `cdn_edge_ips`).
- Direct: existing front/direct configs + UDP/raw protocols.
- MTProto/Telegram: Arvan HTTP CDN cannot carry raw MTProto/FakeTLS TCP;
  a CDN-address tg:// link would be fake. MTProto is Direct-only (telemt,
  nginx stream SNI split). Alternative for filtered direct IP: WS-based
  protocols via CDN; Telegram itself via those configs.
- Health: online only with TCP+handshake evidence; TCP-only = unknown,
  slow/handshake-fail = degraded, connect fail = unreachable,
  disabled = offline. tls/handshake/data_transfer reported not_tested
  until a real client probe exists — never fake green.
