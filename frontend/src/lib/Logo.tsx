export default function Logo({ size = 40 }: { size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="Vireon" className="shrink-0">
    <rect width="64" height="64" rx="12" fill="#3182ce" />
    <path d="M32 9l15 5.5V28c0 10.5-6.5 19-15 25C23.5 47 17 38.5 17 28V14.5z" fill="none" stroke="#ffffff" strokeWidth="3.5" strokeLinejoin="round" />
    <path d="M23 23l9 17 9-17" fill="none" stroke="#ffffff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
  </svg>;
}
