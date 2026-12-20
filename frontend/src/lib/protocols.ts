export const PROTOCOLS = [
  { id: 'vless', name: 'VLESS' },
  { id: 'vmess', name: 'VMess' },
  { id: 'trojan', name: 'Trojan' },
  { id: 'shadowsocks', name: 'Shadowsocks' },
  { id: 'wireguard', name: 'WireGuard' },
  { id: 'mtproto', name: 'MTProto' },
  { id: 'openvpn', name: 'OpenVPN' },
] as const;
export const protoName = (id: string) => PROTOCOLS.find(p => p.id === String(id).toLowerCase())?.name ?? id;
