/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        surface: {
          0: '#09090b',   // zinc-950
          1: '#18181b',   // zinc-900
          2: '#27272a',   // zinc-800
          3: '#3f3f46',   // zinc-700
        },
        accent: '#e4e4e7',      // zinc-200 — primary text/accent (warm white)
        muted:  '#a1a1aa',      // zinc-400
        dim:    '#71717a',      // zinc-500
        border: '#27272a',      // zinc-800
        // Semantic — restrained palette
        green:  '#22c55e',
        red:    '#ef4444',
        amber:  '#f59e0b',
        blue:   '#3b82f6',
        violet: '#8b5cf6',
      },
      fontFamily: {
        sans: ['"Inter"', '"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', '"Fira Code"', 'monospace'],
      },
      fontSize: {
        '2xs': ['0.625rem', { lineHeight: '0.875rem' }],
      },
      animation: {
        'fade-in': 'fadeIn 0.6s ease-out forwards',
        'slide-up': 'slideUp 0.5s ease-out forwards',
        'pulse-dot': 'pulseDot 2s infinite',
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        slideUp: {
          '0%': { opacity: '0', transform: 'translateY(12px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        pulseDot: {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.4' },
        },
      },
    },
  },
  plugins: [],
}
