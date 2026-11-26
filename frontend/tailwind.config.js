/** @type {import('tailwindcss').Config} */
// Colours are CSS variables (see index.css) so Day / Night swap instantly.
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    borderRadius: { none: "0", sm: "2px", DEFAULT: "3px", md: "6px", lg: "10px", full: "9999px" },
    extend: {
      fontFamily: {
        display: ['"Fraunces Variable"', "Georgia", "serif"],
        mono: ['"IBM Plex Mono"', "Consolas", "monospace"],
        sans: ['"IBM Plex Sans Condensed"', '"Arial Narrow"', "sans-serif"],
      },
      colors: {
        paper: v("paper"),
        sheet: v("sheet"),
        stripe: v("stripe"),
        ink: v("ink"),
        ink2: v("ink2"),
        mute: v("mute"),
        rule: v("rule"),
        signal: v("signal"),
        high: v("high"),
        mod: v("mod"),
        safe: v("safe"),
        pen: v("pen"),
        brass: v("brass"),
      },
      transitionTimingFunction: {
        // The "expo out" curve most premium sites use for UI motion.
        silk: "cubic-bezier(0.16, 1, 0.3, 1)",
      },
      keyframes: {
        rise: { from: { opacity: 0, transform: "translateY(14px)" }, to: { opacity: 1, transform: "none" } },
        blink: { "0%,49%": { opacity: 1 }, "50%,100%": { opacity: 0 } },
        ticker: { from: { transform: "translateX(0)" }, to: { transform: "translateX(-50%)" } },
        dash: { to: { strokeDashoffset: -20 } },
        flicker: {
          "0%,100%": { opacity: 0.85 }, "8%": { opacity: 0.7 }, "12%": { opacity: 0.95 }, "30%": { opacity: 0.78 },
          "45%": { opacity: 0.9 }, "62%": { opacity: 0.74 }, "80%": { opacity: 0.96 },
        },
        sway: { "0%,100%": { transform: "rotate(-2.2deg)" }, "50%": { transform: "rotate(2.2deg)" } },
        breathe: { "0%,100%": { transform: "translateY(0)" }, "50%": { transform: "translateY(-1.5px)" } },
        sweep: { from: { transform: "rotate(0deg)" }, to: { transform: "rotate(360deg)" } },
        shine: { from: { transform: "translateX(-120%)" }, to: { transform: "translateX(220%)" } },
        scan: { from: { transform: "translateY(-100%)" }, to: { transform: "translateY(100%)" } },
      },
      animation: {
        rise: "rise .8s cubic-bezier(0.16,1,0.3,1) both",
        blink: "blink 1.1s steps(1) infinite",
        ticker: "ticker 80s linear infinite",
        dash: "dash 1s linear infinite",
        flicker: "flicker 3.2s ease-in-out infinite",
        sway: "sway 4.8s ease-in-out infinite",
        breathe: "breathe 5s ease-in-out infinite",
        sweep: "sweep 6s linear infinite",
        shine: "shine 2.8s cubic-bezier(0.16,1,0.3,1) infinite",
        scan: "scan 1.8s linear infinite",
      },
    },
  },
  plugins: [],
};
