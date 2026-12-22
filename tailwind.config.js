/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        // Warm Editorial Clean surfaces
        canvas: '#FAF8F5',
        well: { DEFAULT: '#F1EDE6', strong: '#EAE5DC', border: '#DFD9CE' },
        surface: '#FFFFFF',
        hairline: { DEFAULT: '#E5E0D8', strong: '#D6CFC4' },

        // Ink scale (text). faint is reserved for non-text decoration only.
        ink: {
          DEFAULT: '#1C1917',
          body: '#44403C',
          muted: '#57534E',
          subtle: '#78716C',
          faint: '#A8A29E',
        },

        // Single interactive accent (clickable affordance only)
        action: { DEFAULT: '#1D4ED8', hover: '#1E3A8A', soft: '#EFF6FF', border: '#BFDBFE' },

        // Passive semantic status (flat tints, never interactive)
        pass: { bg: '#ECFDF5', fg: '#047857', bd: '#A7F3D0' },
        warn: { bg: '#FFFBEB', fg: '#B45309', bd: '#FDE68A' },
        crit: { bg: '#FFF1F2', fg: '#BE123C', bd: '#FECDD3' },
        info: { bg: '#F0F9FF', fg: '#0369A1', bd: '#BAE6FD' },

        // Dark warm console (JSON / runner logs only)
        console: { DEFAULT: '#1C1917', panel: '#18181B', text: '#E7E5E4', muted: '#A8A29E' },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        // Tailwind v3 has no built-in 2xs; define it here.
        '2xs': '0 1px 2px rgba(28, 25, 23, 0.06)',
        card: '0 1px 2px rgba(28, 25, 23, 0.04), 0 10px 24px -14px rgba(28, 25, 23, 0.14)',
        lift: '0 2px 4px rgba(28, 25, 23, 0.06), 0 14px 30px -14px rgba(28, 25, 23, 0.20)',
      },
      backgroundImage: {
        'cyber-grid':
          'linear-gradient(to right, rgba(120, 113, 108, 0.10) 1px, transparent 1px), linear-gradient(to bottom, rgba(120, 113, 108, 0.10) 1px, transparent 1px)',
      },
      backgroundSize: {
        'grid-32': '40px 40px',
      },
      animation: {
        'pulse-fast': 'pulse 3.2s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
    },
  },
  plugins: [],
};
