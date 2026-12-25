// AmneziaWG is a variant of the wireguard credential (same keypair,
// obfuscated handshake, settings under the WireGuard card) — it is
// NOT a selectable user protocol and has no settings card of its own.
// Sending 'amneziawg' as a user protocol used to fail user creation.
export const PROTOCOLS = [
  { id: 'vless', name: 'VLESS' },
  { id: 'vmess', name: 'VMess' },
  { id: 'trojan', name: 'Trojan' },
  { id: 'shadowsocks', name: 'Shadowsocks' },
  { id: 'hysteria2', name: 'Hysteria2' },
  { id: 'wireguard', name: 'WireGuard' },
  { id: 'mtproto', name: 'MTProto' },
  { id: 'sudoku', name: 'Sudoku' },
] as const;
// Name lookup also knows subscription-only variants.
const NAMES: Record<string, string> = { amneziawg: 'AmneziaWG' };
export const protoName = (id: string) =>
  PROTOCOLS.find(p => p.id === String(id).toLowerCase())?.name
  ?? NAMES[String(id).toLowerCase()] ?? id;
