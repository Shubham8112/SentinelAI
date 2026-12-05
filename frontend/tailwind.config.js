/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#060B16',
          surface: '#0D1424',
          card: '#11192C',
          border: '#1E293B',
          accent: '#38BDF8',
          blue: '#3B82F6',
        },
      },
    },
  },
  plugins: [],
}
