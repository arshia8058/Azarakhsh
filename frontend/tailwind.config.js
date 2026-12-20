/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: {
    colors: { ink:'#050807', panel:'#0c110e', panel2:'#111813', line:'#1e2b23', neon:'#00e676', neonDim:'#14c96a', muted:'#8fa398' },
    fontFamily: { sans: ['Vazirmatn Variable','Vazirmatn','Tahoma','system-ui','sans-serif'] },
    boxShadow: { glow:'0 0 24px rgba(0,230,118,.16)' },
    keyframes: { fadeUp:{from:{opacity:'0',transform:'translateY(6px)'},to:{opacity:'1',transform:'none'}} },
    animation: { fadeUp:'fadeUp .35s ease both' }
  }},
  plugins: []
};
