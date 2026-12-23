import { useId } from 'react';

/** AZARAKHSH mark: one bold lightning bolt (amber gradient) heroed on a
 * violet squircle — the bolt alone is the brand. */
export default function Logo({ size = 40 }: { size?: number }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
  const bg = `azarakhsh-bg-${uid}`, boltGrad = `azarakhsh-bolt-${uid}`;
  return <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="AZARAKHSH آذرخش" className="shrink-0">
    <defs>
      <linearGradient id={bg} x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor="#2B2450" />
        <stop offset=".55" stopColor="#1A1633" />
        <stop offset="1" stopColor="#0B0918" />
      </linearGradient>
      <linearGradient id={boltGrad} x1="0" y1="0" x2=".6" y2="1">
        <stop offset="0" stopColor="#FFCF6B" />
        <stop offset=".55" stopColor="#FFB224" />
        <stop offset="1" stopColor="#FF8A3D" />
      </linearGradient>
    </defs>
    <rect x=".75" y=".75" width="62.5" height="62.5" rx="17.5" fill={`url(#${bg})`} stroke="#8B5CF6" strokeOpacity=".45" strokeWidth="1.5" />
    <path d="M38 6L18 38h11l-3 20 22-32H36z" fill={`url(#${boltGrad})`} stroke={`url(#${boltGrad})`} strokeWidth="3" strokeLinejoin="round" />
  </svg>;
}
