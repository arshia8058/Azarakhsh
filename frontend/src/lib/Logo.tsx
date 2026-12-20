export default function Logo({ size = 40 }: { size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="Vireon" className="shrink-0 drop-shadow-[0_0_14px_rgba(0,230,118,.35)]">
    <defs><linearGradient id="vireon-g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stopColor="#00e676" /><stop offset="1" stopColor="#00bfa5" /></linearGradient></defs>
    <rect width="64" height="64" rx="16" fill="#050807" />
    <path d="M32 7l17 6v15c0 12-7.5 21.5-17 29C22.5 49.5 15 40 15 28V13z" fill="none" stroke="url(#vireon-g)" strokeWidth="3.5" strokeLinejoin="round" />
    <path d="M22 22l10 19 10-19" fill="none" stroke="url(#vireon-g)" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    <circle cx="32" cy="17" r="2.6" fill="#00e676" />
  </svg>;
}
