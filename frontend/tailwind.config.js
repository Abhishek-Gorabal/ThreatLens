/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
      colors: {
        soc: {
          bg: '#090d16',
          panel: '#0f172a',
          border: '#1e293b',
          cyan: '#06b6d4',
          crimson: '#f43f5e',
          amber: '#f59e0b',
          emerald: '#10b981'
        }
      }
    },
  },
  plugins: [],
}
