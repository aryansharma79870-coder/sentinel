import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { io } from "socket.io-client";
import { API_URL, api, session } from "../lib/api.js";
import { typeLabel } from "../lib/format.js";

const Ctx = createContext(null);
export const useApp = () => useContext(Ctx);

const PREF_SOUND = "sentinel_sound";

function readPref(key, fallback) {
  try { const v = localStorage.getItem(key); return v === null ? fallback : v === "1"; } catch { return fallback; }
}

/** Short two-tone chime, higher/faster for critical. No audio files needed. */
function playChime(critical) {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const notes = critical ? [880, 660, 880] : [660, 520];
    notes.forEach((freq, i) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      const t = ctx.currentTime + i * 0.16;
      gain.gain.setValueAtTime(0.0001, t);
      gain.gain.exponentialRampToValueAtTime(0.18, t + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.15);
      osc.connect(gain).connect(ctx.destination);
      osc.start(t);
      osc.stop(t + 0.16);
    });
    setTimeout(() => ctx.close(), 1200);
  } catch { /* audio blocked until the user interacts */ }
}

export function AppProvider({ email, onLogout, children }) {
  const [version, setVersion] = useState(0);        // bumps whenever data changes
  const [stats, setStats] = useState(null);
  const [statsError, setStatsError] = useState(null);
  const [connected, setConnected] = useState(false);
  const [feed, setFeed] = useState([]);              // recent live alerts (bell)
  const [unread, setUnread] = useState(0);
  const [toasts, setToasts] = useState([]);
  const [sound, setSoundState] = useState(() => readPref(PREF_SOUND, true));
  const [drawer, setDrawer] = useState({ id: null, ids: [] });
  const [theme, setThemeState] = useState(() => document.documentElement.dataset.theme || "day");
  const setTheme = useCallback((t) => {
    document.documentElement.dataset.theme = t;
    setThemeState(t);
    try { localStorage.setItem("sentinel_theme", t); } catch { /* ignore */ }
  }, []);
  const soundRef = useRef(sound);
  soundRef.current = sound;
  const bumpTimer = useRef(null);

  const bump = useCallback(() => {
    clearTimeout(bumpTimer.current);
    bumpTimer.current = setTimeout(() => setVersion((v) => v + 1), 250);
  }, []);

  const setSound = useCallback((on) => {
    setSoundState(on);
    try { localStorage.setItem(PREF_SOUND, on ? "1" : "0"); } catch { /* ignore */ }
  }, []);

  // ── Stats (header counts, charts) ─────────────────────────────────
  useEffect(() => {
    let cancelled = false;
    api.stats()
      .then((s) => { if (!cancelled) { setStats(s); setStatsError(null); } })
      .catch((e) => { if (!cancelled) setStatsError(e.message); });
    return () => { cancelled = true; };
  }, [version]);

  // ── Toasts ────────────────────────────────────────────────────────
  const dismissToast = useCallback((id) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const pushToast = useCallback((toast) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((t) => [{ id, ...toast }, ...t].slice(0, 4));
    setTimeout(() => dismissToast(id), toast.duration || 9000);
  }, [dismissToast]);

  // ── Live socket ───────────────────────────────────────────────────
  useEffect(() => {
    const socket = io(API_URL, { auth: { token: session.token }, reconnectionDelayMax: 8000 });
    socket.on("connect", () => setConnected(true));
    socket.on("disconnect", () => setConnected(false));
    socket.on("connect_error", () => setConnected(false));

    socket.on("new_alert", (alert) => {
      bump();
      const serious = alert.risk_level === "high" || alert.risk_level === "critical";
      setFeed((f) => [alert, ...f.filter((a) => a.id !== alert.id)].slice(0, 12));
      // A repeat detection only updates the counter; do not re-alert for it.
      if (!serious || (alert.evidence?.occurrences ?? 1) > 1) return;

      setUnread((n) => n + 1);
      pushToast({ kind: "alert", alert });
      if (soundRef.current) playChime(alert.risk_level === "critical");
      if ("Notification" in window && Notification.permission === "granted") {
        try {
          new Notification(`Sentinel · ${alert.risk_level.toUpperCase()} ${typeLabel(alert)}`, {
            body: `${alert.target}\n${alert.explanation?.what_happened || alert.reasoning || ""}`,
            tag: alert.id,
            requireInteraction: alert.risk_level === "critical",
          });
        } catch { /* ignore */ }
      }
    });
    socket.on("incident_updated", bump);

    return () => socket.disconnect();
  }, [bump, pushToast]);

  // Fallback refresh if the socket is down.
  useEffect(() => {
    if (connected) return undefined;
    const t = setInterval(() => setVersion((v) => v + 1), 20000);
    return () => clearInterval(t);
  }, [connected]);

  // ── Actions ───────────────────────────────────────────────────────
  const updateIncident = useCallback(async (id, changes) => {
    const updated = await api.updateIncident(id, changes);
    bump();
    return updated;
  }, [bump]);

  const openIncident = useCallback((id, ids) => setDrawer((d) => ({ id, ids: ids || d.ids })), []);
  const closeIncident = useCallback(() => setDrawer((d) => ({ ...d, id: null })), []);
  const markRead = useCallback(() => setUnread(0), []);

  const value = useMemo(() => ({
    email, onLogout, version, bump, stats, statsError, connected, feed, unread, markRead,
    toasts, dismissToast, pushToast, sound, setSound,
    drawer, openIncident, closeIncident, updateIncident, theme, setTheme,
  }), [email, onLogout, version, bump, stats, statsError, connected, feed, unread, markRead,
       toasts, dismissToast, pushToast, sound, setSound, drawer, openIncident, closeIncident, updateIncident,
       theme, setTheme]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
