/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: {
    colors: { ink:'#161a22', sidebar:'#1b2029', panel:'#1f2531', panel2:'#242c3b', line:'#2d3647', primary:'#3182ce', primaryHover:'#2b6cb0', primaryText:'#63b3ed', success:'#68d391', muted:'#a0aec0' },
    fontFamily: { sans: ['Vazirmatn Variable','Vazirmatn','Tahoma','system-ui','sans-serif'] },
    boxShadow: { card:'0 1px 3px rgba(0,0,0,.35)' },
    keyframes: { fadeUp:{from:{opacity:'0',transform:'translateY(6px)'},to:{opacity:'1',transform:'none'}} },
    animation: { fadeUp:'fadeUp .2s ease both' }
  }},
  plugins: []
};
