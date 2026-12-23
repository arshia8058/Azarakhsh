/** @type {import('tailwindcss').Config} */
// AZARAKHSH (آذرخش = lightning) identity: deep violet-black surfaces,
// electric-amber primary (the bolt), violet accent, decoupled success.
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: {
    colors: {
      ink: '#080711', sidebar: '#0B0918', panel: '#121024', panel2: '#1A1633',
      line: '#2B2450', lineSoft: '#1E1A38',
      primary: '#FFB224', primaryHover: '#FFC24D', primaryText: '#FFCF6B',
      accent: '#8B5CF6', accentText: '#C4B5FD',
      success: '#34D399', warning: '#FF8A3D',
      muted: '#AAA3C7', faint: '#7E76A3', input: '#0A0817', text: '#F5F3FF',
    },
    fontFamily: { sans: ['Vazirmatn Variable','Vazirmatn','Tahoma','system-ui','sans-serif'] },
    borderRadius: { lg: '12px', xl: '14px', '2xl': '18px', '3xl': '24px' },
    boxShadow: {
      card: '0 10px 30px rgba(0,0,0,.35), inset 0 1px 0 rgba(196,181,253,.06)',
      glow: '0 0 24px rgba(255,178,36,.22)',
    },
    keyframes: { fadeUp:{from:{opacity:'0',transform:'translateY(6px)'},to:{opacity:'1',transform:'none'}} },
    animation: { fadeUp:'fadeUp .2s ease both' }
  }},
  plugins: []
};
