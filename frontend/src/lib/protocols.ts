export const PROTOCOLS = [
  { id: 'vless', name: 'VLESS' },
  { id: 'vmess', name: 'VMess' },
  { id: 'trojan', name: 'Trojan' },
  { id: 'shadowsocks', name: 'Shadowsocks' },
  { id: 'hysteria2', name: 'Hysteria2' },
  { id: 'wireguard', name: 'WireGuard' },
  { id: 'amneziawg', name: 'AmneziaWG' },
  { id: 'mtproto', name: 'MTProto' },
  { id: 'sudoku', name: 'Sudoku' },
] as const;
export const protoName = (id: string) => PROTOCOLS.find(p => p.id === String(id).toLowerCase())?.name ?? id;
