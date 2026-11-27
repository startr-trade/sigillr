// Tailwind standalone CLI (v3) configuration for `make css`. The output, assets/app.css, is
// committed and embedded in the binary, so neither cargo nor `make ci` needs this tool.
// Colours and fonts follow the brand assets in assets/brand/ (the Sigillr mark and lockups).
/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [__dirname + "/../templates/**/*.html"],
  theme: {
    extend: {
      colors: {
        seal: "#26317E",    // lockup navy
        saffron: "#E8871E", // lockup arrow
        muted: "#8A8FA8",   // lockup origin word
      },
      fontFamily: {
        sans: [
          "system-ui", "-apple-system", "Segoe UI", "Roboto", "Noto Sans",
          "Helvetica Neue", "Arial", "sans-serif",
        ],
      },
    },
  },
  plugins: [],
};
