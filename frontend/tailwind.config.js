import colors from 'tailwindcss/colors';

/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['"DM Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        display: ['"Plus Jakarta Sans"', '"DM Sans"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      colors: {
        slate: {
          ...colors.slate,
          700: '#353266',
          800: '#24224a',
          900: '#14132b',
          950: '#0c0b1a',
        },
        brand: {
          300: '#e9d5ff',
          400: '#a78bfa',
          500: '#7c3aed',
          600: '#6d28d9',
          700: '#5b21b6',
        },
        accent: {
          300: '#bae6fd',
          400: '#7dd3fc',
          500: '#38bdf8',
          600: '#0284c7',
        },
      },
    },
  },
  plugins: [],
};
