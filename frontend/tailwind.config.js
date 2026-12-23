/** @type {import('tailwindcss').Config} */
// AZARAKHSH (آذرخش = lightning) identity — obsidian night surfaces,
// white-hot amber bolt (primary), ice-blue storm front (secondary).
// Token names are stable: pages consume these names, never raw hex.
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: {
    colors: {
      ink: '#05070C', sidebar: '#070A12', panel: '#0C101B', panel2: '#121826',
      line: '#26334C', lineSoft: '#17202F',
      primary: '#FFB224', primaryHover: '#FFC24D', primaryText: '#FFCF6B',
      accent: '#38BDF8', accentText: '#7DD3FC',
      success: '#34D399', warning: '#FF8A3D',
      muted: '#A3B1C6', faint: '#6E7D94', input: '#070B13', text: '#F4F7FC',
    },
    fontFamily: { sans: ['Vazirmatn Variable','Vazirmatn','Tahoma','system-ui','sans-serif'] },
    borderRadius: { lg: '10px', xl: '12px', '2xl': '16px', '3xl': '22px' },
    boxShadow: {
      card: '0 14px 34px rgba(0,0,0,.45), inset 0 1px 0 rgba(125,211,252,.07)',
      glow: '0 0 26px rgba(255,178,36,.28), 0 6px 18px rgba(255,140,0,.18)',
      ice: '0 0 22px rgba(56,189,248,.20)',
      pop: '0 24px 60px rgba(0,0,0,.6), inset 0 1px 0 rgba(255,207,107,.10)',
    },
    backgroundImage: {
      'storm-lines': 'repeating-linear-gradient(115deg, rgba(125,211,252,.05) 0 1px, transparent 1px 14px)',
      'bolt': 'linear-gradient(120deg,#FFE9B0 0%,#FFB224 45%,#FF8A1E 100%)',
      'icefront': 'linear-gradient(120deg,#BAE6FD 0%,#38BDF8 55%,#2563EB 100%)',
      'sheen': 'linear-gradient(160deg, rgba(125,211,252,.07), transparent 42%)',
    },
    keyframes: {
      fadeUp: { from: { opacity: '0', transform: 'translateY(7px)' }, to: { opacity: '1', transform: 'none' } },
      shimmer: { from: { backgroundPosition: '200% 0' }, to: { backgroundPosition: '-200% 0' } },
      boltPulse: { '0%,100%': { opacity: '1', transform: 'scale(1)' }, '50%': { opacity: '.55', transform: 'scale(.92)' } },
      liveDot: { '0%': { boxShadow: '0 0 0 0 rgba(52,211,153,.45)' }, '70%': { boxShadow: '0 0 0 6px rgba(52,211,153,0)' }, '100%': { boxShadow: '0 0 0 0 rgba(52,211,153,0)' } },
      overlayIn: { from: { opacity: '0' }, to: { opacity: '1' } },
    },
    animation: {
      fadeUp: 'fadeUp .22s ease both',
      shimmer: 'shimmer 1.6s linear infinite',
      boltPulse: 'boltPulse 1.1s ease-in-out infinite',
      liveDot: 'liveDot 2s ease-out infinite',
      overlayIn: 'overlayIn .18s ease both',
    },
  }},
  plugins: []
};
