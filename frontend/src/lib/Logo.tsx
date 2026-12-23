import { useId } from 'react';

/** AZARAKHSH mark: a bolt fractured by a diagonal storm-shear — the
 * white-hot amber upper shard, the ice-blue lower shard knocked off-axis,
 * on a bolt-cut obsidian tile with faint storm lines. */
export default function Logo({ size = 40 }: { size?: number }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
  const tile = `az-tile-${uid}`, hot = `az-hot-${uid}`, ice = `az-ice-${uid}`;
  const clipTile = `az-ct-${uid}`, clipTop = `az-cu-${uid}`, clipLow = `az-cl-${uid}`;
  const bolt = 'M40 5L17 37h12l-5 22 23-34H35z';
  return <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="AZARAKHSH آذرخش" className="shrink-0 drop-shadow-[0_4px_14px_rgba(255,178,36,.25)]">
    <defs>
      <linearGradient id={tile} x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#16203A" />
        <stop offset=".55" stopColor="#0C101B" />
        <stop offset="1" stopColor="#05070C" />
      </linearGradient>
      <linearGradient id={hot} x1="0" y1="0" x2=".5" y2="1">
        <stop offset="0" stopColor="#FFF3C4" />
        <stop offset=".45" stopColor="#FFC24D" />
        <stop offset="1" stopColor="#FF8A1E" />
      </linearGradient>
      <linearGradient id={ice} x1="0" y1="0" x2=".5" y2="1">
        <stop offset="0" stopColor="#BAE6FD" />
        <stop offset="1" stopColor="#0284C7" />
      </linearGradient>
      <clipPath id={clipTile}><path d="M17 2h45v45L47 62H2V17z" /></clipPath>
      <clipPath id={clipTop}><path d="M0 0h64v23L0 39z" /></clipPath>
      <clipPath id={clipLow}><path d="M0 43l64-16v37H0z" /></clipPath>
    </defs>
    <path d="M17 2h45v45L47 62H2V17z" fill={`url(#${tile})`} stroke="#38BDF8" strokeOpacity=".35" strokeWidth="1.5" strokeLinejoin="round" />
    <g clipPath={`url(#${clipTile})`} stroke="#7DD3FC" strokeOpacity=".16" strokeWidth="1.4">
      <path d="M-6 52L30-6M6 64L48-4M24 66L62 4" fill="none" />
    </g>
    <g clipPath={`url(#${clipTop})`}>
      <path d={bolt} fill={`url(#${hot})`} stroke={`url(#${hot})`} strokeWidth="2.5" strokeLinejoin="round" />
    </g>
    <g clipPath={`url(#${clipLow})`} transform="translate(-2.5 1.5)">
      <path d={bolt} fill={`url(#${ice})`} stroke={`url(#${ice})`} strokeWidth="2.5" strokeLinejoin="round" />
    </g>
  </svg>;
}
