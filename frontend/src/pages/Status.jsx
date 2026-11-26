import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { api } from "../lib/api.js";
import { SEVERITY, TYPES, timeAgo, truncate } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { Empty, Skeleton, Spinner } from "../components/ui.jsx";
import { Marshal, WantedPoster } from "../components/Western.jsx";
import { CountUp, EASE, Headline, Reveal, item, stagger } from "../components/Motion.jsx";

/** The hero: one sentence that says how things stand, and the marshal on watch. */
function Hero({ stats, go, email }) {
  if (!stats) return <Skeleton className="h-[360px]" />;
  const needs = stats.needs_attention;
  const crit = stats.active_by_level.critical;
  const name = (email || "").split("@")[0];
  const hour = new Date().getHours();
  const hello = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
  const title = needs > 0
    ? `${needs} ${needs === 1 ? "threat needs" : "threats need"} your attention.`
    : "All clear. Nothing needs you.";

  return (
    <section className="relative grid items-center gap-8 overflow-hidden border border-rule bg-sheet px-6 py-10 md:grid-cols-[1fr_auto] md:px-12 md:py-12">
      <div className="engrave pointer-events-none absolute inset-y-0 right-0 hidden w-[42%] opacity-60 [mask-image:linear-gradient(90deg,transparent,#000_40%)] md:block" />
      <div className="relative">
        <motion.p className="label" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.8, delay: 0.1 }}>
          {hello}, {name} · the marshal's report
        </motion.p>
        <h1 className={`display mt-3 max-w-[16ch] text-[44px] font-[560] leading-[0.98] tracking-[-0.025em] md:text-[64px] ${needs > 0 ? "text-ink" : "text-ink"}`}>
          <Headline text={title} delay={0.15} />
        </h1>
        <motion.p initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.9, ease: EASE, delay: 0.55 }}
                  className="mt-5 max-w-xl text-[16.5px] leading-relaxed text-ink2">
          {needs > 0 ? (
            <>
              The marshal posted a wanted notice for each one
              {crit > 0 ? <>, and <b className="font-semibold text-signal">{crit} {crit === 1 ? "is" : "are"} critical</b></> : null}.
              Open a notice to see the evidence and what to do; mark it captured once it is handled.
            </>
          ) : (
            <>He is still watching your downloads, copied links, running programs and network connections, and will post a notice the moment something looks wrong.</>
          )}
        </motion.p>
        <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.9, ease: EASE, delay: 0.7 }}
                    className="mt-7 flex flex-wrap gap-2.5">
          {needs > 0
            ? <button className="btn-signal" onClick={() => go("incidents", { status: "open" })}>See the wanted notices →</button>
            : <button className="btn-ink" onClick={() => go("file")}>Scan a file →</button>}
          <button className="btn-line" onClick={() => go("link")}>Check a link</button>
          <button className="btn-ghost" onClick={() => go("network")}>Network map</button>
        </motion.div>
      </div>

      <motion.figure className="relative mx-auto md:mx-0"
                     initial={{ opacity: 0, x: 24 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 1.2, ease: EASE, delay: 0.25 }}>
        <Marshal size={200} mood={needs > 0 ? "alert" : "clear"} />
        <figcaption className="label mt-1 text-center">
          <span className={`mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle ${needs > 0 ? "animate-blink bg-signal" : "bg-safe"}`} />
          {needs > 0 ? "On the trail" : "On watch"}
        </figcaption>
      </motion.figure>
    </section>
  );
}

/** The three most dangerous open cases, as notices. */
function MostWanted({ go }) {
  const { version, openIncident, updateIncident } = useApp();
  const [items, setItems] = useState(null);
  const [busy, setBusy] = useState(null);

  useEffect(() => {
    let cancelled = false;
    api.incidents({ status: "open", limit: 100 })
      .then((d) => {
        if (cancelled) return;
        setItems(d.items.filter((i) => i.risk_level !== "low")
          .sort((a, b) => SEVERITY[b.risk_level].rank - SEVERITY[a.risk_level].rank || b.risk_score - a.risk_score));
      })
      .catch(() => !cancelled && setItems([]));
    return () => { cancelled = true; };
  }, [version]);

  const act = useCallback(async (id, status) => {
    setBusy(id);
    try { await updateIncident(id, { status }); } finally { setBusy(null); }
  }, [updateIncident]);
  const ids = useMemo(() => (items || []).map((i) => i.id), [items]);

  return (
    <section>
      <Reveal className="mb-5 flex items-end justify-between gap-3 border-b border-ink pb-2">
        <div>
          <p className="label">Most wanted</p>
          <h2 className="display text-[32px] font-[560] leading-none tracking-[-0.02em] text-ink">Deal with these first</h2>
        </div>
        <button className="link font-mono text-[11.5px] uppercase tracking-wider text-ink2" onClick={() => go("incidents", { status: "open" })}>
          All notices →
        </button>
      </Reveal>
      {items === null ? (
        <div className="grid gap-6 md:grid-cols-3"><Skeleton className="h-80" /><Skeleton className="h-80" /><Skeleton className="h-80" /></div>
      ) : items.length === 0 ? (
        <Reveal className="border border-dashed border-rule px-6 py-12 text-center">
          <p className="display text-[28px] text-safe">No one is wanted</p>
          <p className="mt-1 text-[14.5px] text-ink2">Every open case is dealt with. New notices appear here the moment the marshal finds something.</p>
        </Reveal>
      ) : (
        <motion.div className="grid gap-6 md:grid-cols-2 xl:grid-cols-3" variants={stagger} initial="hidden" whileInView="show" viewport={{ once: true, margin: "-40px" }}>
          {items.slice(0, 3).map((i) => (
            <motion.div key={i.id} variants={item}>
              <WantedPoster incident={i} onOpen={() => openIncident(i.id, ids)}>
                {busy === i.id ? <Spinner /> : (
                  <>
                    <button className="btn-ink !px-3 !py-1.5 !text-[10.5px]" onClick={() => act(i.id, "resolved")} title="It has been dealt with">Captured</button>
                    <button className="btn-ghost !px-3 !py-1.5 !text-[10.5px]" onClick={() => act(i.id, "false_positive")} title="It is harmless">Pardon</button>
                    <button className="btn-line !px-3 !py-1.5 !text-[10.5px]" onClick={() => openIncident(i.id, ids)}>Open file</button>
                  </>
                )}
              </WantedPoster>
            </motion.div>
          ))}
        </motion.div>
      )}
      {items && items.length > 3 && (
        <p className="mt-5 text-center font-mono text-[11.5px] uppercase tracking-wider text-mute">
          + {items.length - 3} more on the wanted board
        </p>
      )}
    </section>
  );
}

/** Three figures, no more. */
function Figures({ stats, go }) {
  const today = stats?.timeline?.[stats.timeline.length - 1];
  const found = today ? today.critical + today.high + today.moderate + today.low : null;
  const cells = [
    ["Checked today", found, "Files, links, programs and connections the marshal looked at", () => go("incidents", { status: "all" }), "text-ink"],
    ["Still wanted", stats?.needs_attention, "Open cases waiting for you", () => go("incidents", { status: "open" }), "text-signal"],
    ["Captured", stats?.by_status?.resolved, "Cases you have dealt with", () => go("incidents", { status: "resolved" }), "text-safe"],
  ];
  return (
    <motion.section className="grid border-y border-ink md:grid-cols-3" variants={stagger} initial="hidden" whileInView="show" viewport={{ once: true }}>
      {cells.map(([k, v, hint, fn, cls], n) => (
        <motion.button key={k} variants={item} onClick={fn}
                       className={`group relative px-6 py-7 text-left transition-colors duration-500 hover:bg-sheet ${n ? "border-t border-rule md:border-l md:border-t-0" : ""}`}>
          <span className="label">{k}</span>
          <CountUp value={v ?? null} className={`display mt-1 block text-[64px] font-[500] leading-none tracking-[-0.03em] ${cls}`} />
          <span className="mt-2 block text-[13.5px] text-ink2">{hint}</span>
          <span className="absolute right-6 top-7 font-mono text-[12px] text-mute transition-transform duration-500 ease-silk group-hover:translate-x-1 group-hover:text-ink">→</span>
        </motion.button>
      ))}
    </motion.section>
  );
}

/** The marshal's log: folded until you want it. */
function Log() {
  const { version, openIncident } = useApp();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState(null);
  useEffect(() => {
    if (!open) return undefined;
    let cancelled = false;
    api.incidents({ limit: 12, status: "" }).then((d) => !cancelled && setItems(d.items)).catch(() => !cancelled && setItems([]));
    return () => { cancelled = true; };
  }, [open, version]);

  return (
    <Reveal as="section" className="border border-rule bg-sheet">
      <button onClick={() => setOpen((o) => !o)} className="flex w-full items-center justify-between gap-3 px-6 py-5 text-left md:px-8" aria-expanded={open}>
        <span>
          <span className="display block text-[22px] font-[560] text-ink">The marshal's log</span>
          <span className="block text-[14px] text-ink2">The last twelve things he checked, newest first.</span>
        </span>
        <motion.span animate={{ rotate: open ? 180 : 0 }} transition={{ duration: 0.5, ease: EASE }} className="font-mono text-[14px] text-ink2">▾</motion.span>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }}
                      transition={{ duration: 0.6, ease: EASE }} className="overflow-hidden">
            <div className="border-t border-rule px-6 pb-6 pt-4 md:px-8">
              {items === null ? <Skeleton className="h-32" /> : items.length === 0 ? (
                <Empty title="Nothing logged yet" hint="Scan a file or a link, or start the agent." />
              ) : (
                <ol className="divide-y divide-rule">
                  {items.map((i, n) => {
                    const s = SEVERITY[i.risk_level] || SEVERITY.low;
                    return (
                      <motion.li key={i.id} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: n * 0.03, ease: EASE }}>
                        <button onClick={() => openIncident(i.id)} className="grid w-full grid-cols-[4.2rem_5.5rem_1fr_auto] items-baseline gap-3 py-2 text-left transition-colors hover:bg-stripe/60">
                          <span className="num text-[11.5px] text-mute">{new Date(i.created_at).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}</span>
                          <span className="font-mono text-[10.5px] font-semibold uppercase tracking-wider" style={{ color: s.color }}>{s.label}</span>
                          <span className="min-w-0 truncate text-[14px] text-ink">
                            <span className="text-mute">{TYPES[i.incident_type]?.scan || "Check"} · </span>
                            <span className="num text-[13px]">{truncate(i.target, 60)}</span>
                          </span>
                          <span className="num hidden text-[11px] text-mute sm:inline">{timeAgo(i.created_at)}</span>
                        </button>
                      </motion.li>
                    );
                  })}
                </ol>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </Reveal>
  );
}

export default function Status({ route }) {
  const { stats, statsError, email } = useApp();
  const { go } = route;
  if (!stats && statsError) {
    return (
      <div className="mx-auto max-w-lg py-10 text-center">
        <div className="flex justify-center"><Marshal size={130} mood="watch" /></div>
        <p className="display mt-4 text-[26px] text-ink">Can't reach the office</p>
        <p className="mt-1 text-[14px] text-ink2">The dashboard could not reach the Sentinel backend. {statsError}</p>
      </div>
    );
  }
  return (
    <div className="space-y-14">
      <Hero stats={stats} go={go} email={email} />
      <MostWanted go={go} />
      <Figures stats={stats} go={go} />
      <Log />
    </div>
  );
}
