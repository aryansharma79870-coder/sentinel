import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion, useScroll, useTransform } from "framer-motion";
import Lenis from "lenis";
import { useApp } from "../state/AppState.jsx";
import { SEVERITY, TYPES, fmtClock, longDate, timeAgo, truncate, typeLabel } from "../lib/format.js";
import { Kbd } from "./ui.jsx";

export const SECTIONS = [
  { page: "status", no: "01", label: "Overview", hint: "Today at a glance" },
  { page: "incidents", no: "02", label: "Wanted", hint: "Every threat found" },
  { page: "file", no: "03", label: "Scan file", hint: "Check a file before opening it" },
  { page: "link", no: "04", label: "Check link", hint: "Check a link before clicking it" },
  { page: "processes", no: "05", label: "Programs", hint: "What is running now" },
  { page: "network", no: "06", label: "Network", hint: "Live map of connections" },
  { page: "response", no: "07", label: "Jail", hint: "Quarantine, blocks and trust" },
  { page: "method", no: "08", label: "Method", hint: "How Sentinel decides" },
];

const SHORTCUTS = [
  ["1 – 8", "Go to a section"],
  ["j / k", "Move through the wanted list"],
  ["Enter", "Open the selected notice"],
  ["x", "Select the highlighted case"],
  ["a / r / f", "Watch · capture · pardon the open case"],
  ["← / →", "Previous / next notice"],
  ["Esc", "Close the notice"],
  ["t", "Switch day / night"],
  ["?", "This card"],
];

const EASE = [0.16, 1, 0.3, 1];

function isTyping(el) {
  return el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable);
}

function Clock() {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t); }, []);
  return <span className="num">{fmtClock(now)}</span>;
}

/** Inertia smooth-scrolling for the whole page; paused while a notice is open. */
function useSmoothScroll(paused) {
  const lenisRef = useRef(null);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return undefined;
    const lenis = new Lenis({ duration: 1.15, easing: (t) => 1 - Math.pow(1 - t, 4), smoothWheel: true });
    lenisRef.current = lenis;
    let raf;
    const loop = (time) => { lenis.raf(time); raf = requestAnimationFrame(loop); };
    raf = requestAnimationFrame(loop);
    return () => { cancelAnimationFrame(raf); lenis.destroy(); lenisRef.current = null; };
  }, []);
  useEffect(() => {
    const l = lenisRef.current;
    if (!l) return;
    if (paused) l.stop(); else l.start();
  }, [paused]);
  return lenisRef;
}

function Dispatches({ onOpen }) {
  const { feed, unread, markRead } = useApp();
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const onDoc = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [open]);

  return (
    <div className="relative h-full" ref={ref}>
      <button onClick={() => { setOpen((o) => !o); markRead(); }}
              className={`flex h-full items-center gap-1.5 px-3 transition-colors duration-300 hover:bg-paper/15 ${unread ? "bg-signal text-paper" : ""}`}
              aria-label={`Dispatches${unread ? `, ${unread} new` : ""}`}>
        Dispatches <span className="num">[{unread || feed.length}]</span>
      </button>
      <AnimatePresence>
        {open && (
          <motion.div
            initial={{ opacity: 0, y: -8, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: -6, scale: 0.98 }}
            transition={{ duration: 0.35, ease: EASE }}
            className="absolute right-0 top-full z-50 mt-1 w-[390px] max-w-[calc(100vw-1rem)] origin-top-right border border-ink bg-sheet text-ink shadow-[0_24px_60px_-20px_rgb(var(--ink)/.45)]">
            <div className="flex items-center justify-between border-b border-ink px-4 py-2">
              <span className="label !text-ink">Dispatches from the marshal</span>
              <span className="label">{feed.length}</span>
            </div>
            {feed.length === 0 ? (
              <p className="px-4 py-8 text-center text-[13px] normal-case tracking-normal text-mute">Nothing yet. The marshal files a dispatch the moment he finds something.</p>
            ) : (
              <ul className="max-h-80 overflow-y-auto normal-case tracking-normal" data-lenis-prevent>
                {feed.map((a, i) => {
                  const s = SEVERITY[a.risk_level] || SEVERITY.low;
                  return (
                    <motion.li key={a.id} initial={{ opacity: 0, x: 8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: i * 0.03, ease: EASE }}
                               className="border-b border-rule last:border-0">
                      <button onClick={() => { setOpen(false); onOpen(a.id); }} className="grid w-full grid-cols-[3.4rem_1fr] gap-3 px-4 py-2.5 text-left transition-colors hover:bg-stripe">
                        <span className="num text-[11px] font-semibold uppercase" style={{ color: s.color }}>{s.label}</span>
                        <span className="min-w-0">
                          <span className="num block truncate text-[12.5px] text-ink">{truncate(a.target, 46)}</span>
                          <span className="block text-[11.5px] text-mute">{typeLabel(a)} · {timeAgo(a.created_at)}</span>
                        </span>
                      </button>
                    </motion.li>
                  );
                })}
              </ul>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

function Modal({ title, onClose, children }) {
  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <motion.div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]" role="dialog" aria-modal="true" aria-label={title}
                onClick={onClose} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.3 }}>
      <motion.div className="marks w-full max-w-md border border-ink bg-sheet p-6" onClick={(e) => e.stopPropagation()}
                  initial={{ opacity: 0, y: 16, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 10 }}
                  transition={{ type: "spring", stiffness: 260, damping: 26 }}>
        <div className="mb-4 flex items-baseline justify-between border-b-2 border-ink pb-2">
          <h3 className="display text-2xl text-ink">{title}</h3>
          <button onClick={onClose} className="label hover:!text-ink">Close ✕</button>
        </div>
        {children}
      </motion.div>
    </motion.div>
  );
}

export default function Shell({ route, children }) {
  const { email, onLogout, stats, connected, sound, setSound, openIncident, theme, setTheme, feed, drawer } = useApp();
  const { page, go } = route;
  const [help, setHelp] = useState(false);
  const needs = stats?.needs_attention ?? 0;
  const crit = stats?.active_by_level?.critical ?? 0;
  useSmoothScroll(Boolean(drawer.id) || help);

  // The nav gains a frosted backdrop and a hairline once the page scrolls.
  const { scrollY } = useScroll();
  const navShadow = useTransform(scrollY, [0, 140], ["0 0 0 rgb(0 0 0 / 0)", "0 10px 30px -18px rgb(0 0 0 / .35)"]);

  useEffect(() => {
    const onKey = (e) => {
      if (isTyping(document.activeElement) || e.metaKey || e.ctrlKey || e.altKey) return;
      if (/^[1-8]$/.test(e.key)) { go(SECTIONS[Number(e.key) - 1].page); return; }
      if (e.key === "?") setHelp(true);
      if (e.key === "t") setTheme(theme === "day" ? "night" : "day");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [go, theme, setTheme]);

  const tickerItems = useMemo(() => (feed.length
    ? feed.slice(0, 8).map((a) => `${(SEVERITY[a.risk_level] || SEVERITY.low).label} · ${typeLabel(a)} · ${truncate(a.target, 40)}`)
    : ["The marshal is watching downloads, copied links, running programs and network connections",
       "High and critical finds raise a desktop alert",
       "Every verdict comes with its evidence"]), [feed]);

  return (
    <div className="min-h-screen">
      {/* ── Ticker strip ─────────────────────────────────────── */}
      <div className="flex h-8 items-center bg-ink font-mono text-[11px] uppercase tracking-[0.12em] text-paper">
        <span className={`flex h-full items-center gap-2 px-3 ${connected ? "" : "bg-mod text-ink"}`}>
          <span className={`h-2 w-2 rounded-full ${connected ? "animate-blink bg-signal" : "bg-ink"}`} />
          {connected ? "Live" : "Reconnecting"}
        </span>
        <div className="relative h-full flex-1 overflow-hidden border-l border-paper/20 [mask-image:linear-gradient(90deg,transparent,#000_6%,#000_94%,transparent)]">
          <div className="absolute flex h-full animate-ticker items-center whitespace-nowrap">
            {[...tickerItems, ...tickerItems].map((t, i) => <span key={i} className="px-6 text-paper/75">◆ {t}</span>)}
          </div>
        </div>
        <div className="flex h-full items-center border-l border-paper/20">
          <span className="hidden px-3 md:inline"><Clock /></span>
          <Dispatches onOpen={(id) => openIncident(id)} />
          <button onClick={() => setSound(!sound)} className="h-full border-l border-paper/20 px-3 transition-colors hover:bg-paper/15">{sound ? "Sound on" : "Muted"}</button>
          <button onClick={() => setTheme(theme === "day" ? "night" : "day")} className="h-full border-l border-paper/20 px-3 transition-colors hover:bg-paper/15" title="Switch theme (t)">
            {theme === "day" ? "☾ Night" : "☀ Day"}
          </button>
        </div>
      </div>

      {/* ── Masthead ─────────────────────────────────────────── */}
      <header className="mx-auto max-w-[1360px] px-4 pt-7 md:px-8">
        <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.9, ease: EASE }}
                    className="grid items-end gap-4 border-b border-ink pb-4 md:grid-cols-[auto_1fr_auto]">
          <div>
            <p className="label">The Marshal's Office · {longDate()}</p>
            <a href="#/status" className="display block text-[56px] font-[640] leading-[0.85] tracking-[-0.035em] text-ink md:text-[70px]">
              Sentinel<span className="text-signal">.</span>
            </a>
          </div>
          <p className="hidden max-w-md self-end pb-1 text-[13.5px] leading-snug text-ink2 xl:block xl:justify-self-center">
            A marshal for this computer: he watches files, links, programs and connections, and posts a wanted notice for anything dangerous.
          </p>
          <div className="flex items-center gap-4 md:justify-self-end">
            <button onClick={() => go("incidents", { status: "open" })} className="group text-right">
              <span className="label block">Status</span>
              <AnimatePresence mode="wait">
                <motion.span key={stats ? `${needs}-${crit}` : "load"} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }}
                             transition={{ duration: 0.4, ease: EASE }}
                             className={`display block text-[26px] font-[600] leading-none ${!stats ? "text-mute" : needs > 0 ? "text-signal" : "text-safe"}`}>
                  {!stats ? "…" : needs > 0 ? `${needs} wanted${crit ? ` · ${crit} dangerous` : ""}` : "All clear"}
                </motion.span>
              </AnimatePresence>
            </button>
            <div className="border-l border-rule pl-4 text-right">
              <span className="label block">Signed in</span>
              <span className="block max-w-[180px] truncate text-[13px] text-ink">{email}</span>
              <button onClick={onLogout} className="link font-mono text-[11px] uppercase tracking-wider text-mute">Sign out</button>
            </div>
          </div>
        </motion.div>
      </header>

      {/* ── Section navigation (sticky, frosted, gliding underline) ─── */}
      <motion.nav style={{ boxShadow: navShadow }} aria-label="Sections"
                  className="sticky top-0 z-40 border-b border-rule bg-paper/80 backdrop-blur-md supports-[backdrop-filter]:bg-paper/70">
        <div className="mx-auto max-w-[1360px] overflow-x-auto px-4 [scrollbar-width:none] md:px-8 [&::-webkit-scrollbar]:hidden">
          <ol className="flex min-w-max">
            {SECTIONS.map((s) => {
              const on = s.page === page;
              return (
                <li key={s.page}>
                  <button onClick={() => go(s.page)} aria-current={on ? "page" : undefined} title={s.hint}
                          className={`group relative flex items-baseline gap-2 px-4 py-3.5 text-left transition-colors duration-300 first:pl-0 ${on ? "text-ink" : "text-mute hover:text-ink"}`}>
                    <span className={`num text-[11px] transition-colors ${on ? "text-signal" : ""}`}>{s.no}</span>
                    <span className={`text-[15px] ${on ? "font-semibold" : ""}`}>{s.label}</span>
                    {s.page === "incidents" && needs > 0 && <sup className="num text-[10px] font-semibold text-signal">{needs}</sup>}
                    {on && <motion.span layoutId="nav-underline" className="absolute inset-x-0 -bottom-px h-[3px] bg-ink group-first:left-0"
                                        transition={{ type: "spring", stiffness: 420, damping: 36 }} />}
                  </button>
                </li>
              );
            })}
          </ol>
        </div>
      </motion.nav>

      <main className="mx-auto max-w-[1360px] px-4 pb-20 pt-9 md:px-8">
        <AnimatePresence mode="wait">
          <motion.div key={page}
                      initial={{ opacity: 0, y: 18, filter: "blur(6px)" }}
                      animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
                      exit={{ opacity: 0, y: -10, filter: "blur(4px)" }}
                      transition={{ duration: 0.55, ease: EASE }}>
            {children}
          </motion.div>
        </AnimatePresence>
      </main>

      <footer className="mx-auto max-w-[1360px] px-4 pb-8 md:px-8">
        <div className="flex flex-wrap items-center justify-between gap-3 border-t-2 border-ink pt-3 font-mono text-[10.5px] uppercase tracking-[0.12em] text-mute">
          <span>Sentinel · the marshal's office for this computer · static, behavioural &amp; reputation analysis · not a replacement for antivirus</span>
          <button onClick={() => setHelp(true)} className="transition-colors hover:text-ink">Shortcuts <Kbd>?</Kbd></button>
        </div>
      </footer>

      <AnimatePresence>
        {help && (
          <Modal title="Shortcuts" onClose={() => setHelp(false)}>
            <dl className="space-y-2">
              {SHORTCUTS.map(([k, d]) => (
                <div key={k} className="flex items-baseline gap-2 text-[14px]">
                  <dt className="text-ink2">{d}</dt>
                  <span className="flex-1 translate-y-[-3px] border-b border-dotted border-rule" />
                  <dd><Kbd>{k}</Kbd></dd>
                </div>
              ))}
            </dl>
          </Modal>
        )}
      </AnimatePresence>
    </div>
  );
}
