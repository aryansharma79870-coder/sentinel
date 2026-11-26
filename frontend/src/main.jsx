import React from "react";
import ReactDOM from "react-dom/client";
// Self-hosted fonts: bundled into the build, so the dashboard works offline.
import "@fontsource-variable/fraunces";
import "@fontsource-variable/fraunces/wght-italic.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@fontsource/ibm-plex-mono/600.css";
import "@fontsource/ibm-plex-sans-condensed/400.css";
import "@fontsource/ibm-plex-sans-condensed/500.css";
import "@fontsource/ibm-plex-sans-condensed/600.css";
import App from "./App.jsx";
import "./index.css";

try {
  const saved = localStorage.getItem("sentinel_theme");
  document.documentElement.dataset.theme = saved === "night" ? "night" : "day";
} catch {
  document.documentElement.dataset.theme = "day";
}

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
