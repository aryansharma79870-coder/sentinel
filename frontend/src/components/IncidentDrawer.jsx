import { useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { api } from "../lib/api.js";
import { SEVERITY, caseNo, fmtDateTime, timeAgo, typeLabel } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { Facts, Kbd, RiskMeter, ScoreLedger, Skeleton, Spinner, Stamp, StatusTag } from "./ui.jsx";
import ResponseBox from "./ResponseBox.jsx";
import { POSTER_WORD, PosterStamp, Seal } from "./Western.jsx";
import { EASE } from "./Motion.jsx";

function Part({ n, title, children }) {
  return (
    <section className="border-t border-rule pt-4">
      <h4 className="mb-2.5 flex items-baseline gap-2">
        <span className="num text-[11px] text-signal">{n}.</span>
        <span className="label !text-ink">{title}</span>
      </h4>
      {children}
    </section>
  );
}

function isTyping(el) {
  return el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable);
}

/** The case file: a full evidence sheet that slides in from the right. */
export default function IncidentDrawer() {
  const { drawer } = useApp();
  return <AnimatePresence>{drawer.id && <CaseFile key="case" />}</AnimatePresence>;
}

const LINE = {
  critical: "Dangerous · deal with this now",
  high: "Likely harmful to this computer",
  moderate: "Suspicious · worth a look",
  low: "Checked and found clean",
};

function CaseFile() {
  const { drawer, closeIncident, openIncident, updateIncident, version, email } = useApp();
  const { id, ids } = drawer;
  const [incident, setIncident] = useState(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [showRaw, setShowRaw] = useState(false);
  const panelRef = useRef(null);

  useEffect(() => {
    if (!id) return undefined;
    let cancelled = false;
    if (incident?.id !== id) { setIncident(null); setLoading(true); }
    api.incident(id)
      .then((d) => { if (!cancelled) { setIncident(d); setError(""); } })
      .catch((e) => { if (!cancelled) setError(e.message); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, version]);

  useEffect(() => { setNote(""); setShowRaw(false); setError(""); }, [id]);
  useEffect(() => { if (id) panelRef.current?.focus(); }, [id]);

  const idx = ids.indexOf(id);
  const prevId = idx > 0 ? ids[idx - 1] : null;
  const nextId = idx >= 0 && idx < ids.length - 1 ? ids[idx + 1] : null;

  const act = useCallback(async (changes) => {
    if (!id || busy) return;
    setBusy(true); setError("");
    try { setIncident(await updateIncident(id, changes)); setNote(""); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }, [id, busy, updateIncident]);

  useEffect(() => {
    if (!id) return undefined;
    const onKey = (e) => {
      if (e.key === "Escape") { closeIncident(); return; }
      if (isTyping(document.activeElement) || e.metaKey || e.ctrlKey || e.altKey) return;
      if ((e.key === "ArrowLeft" || e.key === "k") && prevId) openIncident(prevId);
      else if ((e.key === "ArrowRight" || e.key === "j") && nextId) openIncident(nextId);
      else if (e.key === "a" && incident?.status === "open") act({ status: "acknowledged" });
      else if (e.key === "r" && incident && incident.status !== "resolved") act({ status: "resolved" });
      else if (e.key === "f" && incident && incident.status !== "false_positive") act({ status: "false_positive" });
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [id, prevId, nextId, incident, act, closeIncident, openIncident]);

  const exp = incident?.explanation;
  const s = SEVERITY[incident?.risk_level] || SEVERITY.low;
  const status = incident?.status || "open";

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label="Case file">
      <motion.div className="absolute inset-0 bg-black/45 backdrop-blur-[3px]" onClick={closeIncident}
                  initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.4 }} />
      <motion.aside ref={panelRef} tabIndex={-1}
                    initial={{ x: "100%" }} animate={{ x: 0 }} exit={{ x: "100%" }}
                    transition={{ type: "spring", stiffness: 260, damping: 32, mass: 0.9 }}
                    className="relative flex h-full w-full max-w-[660px] flex-col border-l border-ink bg-sheet shadow-[-30px_0_80px_-40px_rgb(0_0_0/.6)] outline-none">
        {/* Header bar */}
        <header className="flex items-center justify-between bg-ink px-5 py-2.5 font-mono text-[11.5px] uppercase tracking-[0.14em] text-paper">
          <span className="flex items-center gap-3">
            <button onClick={() => prevId && openIncident(prevId)} disabled={!prevId} className="transition-opacity hover:opacity-70 disabled:opacity-30" aria-label="Previous case">←</button>
            <span>Case file</span>
            <button onClick={() => nextId && openIncident(nextId)} disabled={!nextId} className="transition-opacity hover:opacity-70 disabled:opacity-30" aria-label="Next case">→</button>
            {ids.length > 1 && idx >= 0 && <span className="text-paper/60">{idx + 1}/{ids.length}</span>}
          </span>
          <button onClick={closeIncident} className="hover:underline" aria-label="Close">Close ✕</button>
        </header>

        <div className="flex-1 overflow-y-auto" data-lenis-prevent>
          {loading && !incident ? (
            <div className="space-y-4 p-6"><Skeleton className="h-24" /><Skeleton className="h-32" /><Skeleton className="h-48" /></div>
          ) : !incident ? (
            <p className="p-8 text-center text-mute">{error || "Case not found."}</p>
          ) : (
            <div className="space-y-5 p-6 pb-10">
              {/* Notice header */}
              <motion.div key={incident.id} initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.7, ease: EASE, delay: 0.1 }}
                          className="marks relative border border-ink/80 p-5">
                <div className="pointer-events-none absolute inset-[5px] border border-rule" />
                <div className="relative flex items-start gap-5">
                  <div className="shrink-0"><Seal type={incident.incident_type} level={incident.risk_level} size={104} /></div>
                  <div className="min-w-0 flex-1">
                    <p className="label">{caseNo(incident.id)} · {typeLabel(incident)} · {timeAgo(incident.created_at)}</p>
                    <h2 className="display mt-1 text-[48px] font-[620] uppercase leading-none tracking-[0.03em]"
                        style={{ color: incident.risk_level === "low" ? "rgb(var(--safe))" : s.color }}>
                      {POSTER_WORD[incident.risk_level] || "Wanted"}
                    </h2>
                    <p className="label mt-1 !tracking-[0.2em]">{LINE[incident.risk_level] || ""}</p>
                  </div>
                </div>
                <p className="num relative mt-4 break-all border-t border-rule pt-3 text-[15px] font-semibold text-ink">{incident.target}</p>
                <p className="display relative mt-1 text-[16px] italic text-ink2">{exp?.headline || typeLabel(incident)}</p>
                <div className="relative mt-3"><StatusTag status={status} /></div>
                {status === "resolved" && <PosterStamp text="Captured" color="rgb(var(--safe))" className="right-5 top-5" />}
                {status === "false_positive" && <PosterStamp text="Pardoned" color="rgb(var(--mute))" className="right-5 top-5" />}
                {status === "acknowledged" && <PosterStamp text="Under watch" color="rgb(var(--pen))" className="right-5 top-5" />}
              </motion.div>

              <RiskMeter score={incident.risk_score} level={incident.risk_level} />

              <section className="border border-ink p-4">
                <h4 className="mb-3 flex items-baseline justify-between">
                  <span className="label !text-ink">Take action</span>
                  <span className="text-[11.5px] text-mute">acts on this computer</span>
                </h4>
                <ResponseBox incident={incident} />
              </section>

              {exp && (
                <>
                  <Part n="1" title="What happened">
                    <p className="text-[16px] leading-relaxed text-ink">{exp.what_happened}</p>
                  </Part>
                  <Part n="2" title="Why it matters">
                    <p className="text-[15px] leading-relaxed text-ink2">{exp.why_risky}</p>
                  </Part>
                  <Part n="3" title="Evidence, and how the score adds up">
                    {exp.breakdown?.length ? (
                      <ScoreLedger signals={exp.breakdown} level={incident.risk_level} total={incident.risk_score} />
                    ) : exp.evidence_points?.length ? (
                      <ul className="space-y-1.5">{exp.evidence_points.map((p, i) => <li key={i} className="text-[14px] text-ink">— {p}</li>)}</ul>
                    ) : <p className="text-[14px] text-mute">No warning signs were found.</p>}
                  </Part>
                  <Part n="4" title="What to do">
                    <ol className="space-y-2">
                      {exp.what_to_do.map((a, i) => (
                        <li key={i} className="grid grid-cols-[1.8rem_1fr] items-baseline border-b border-dotted border-rule pb-2 text-[15px] text-ink last:border-0">
                          <span className="display text-xl leading-none" style={{ color: s.color }}>{i + 1}</span>{a}
                        </li>
                      ))}
                    </ol>
                  </Part>
                </>
              )}

              <Part n="5" title="On file">
                <Facts rows={[
                  ["Case number", caseNo(incident.id)],
                  ["Filed", fmtDateTime(incident.created_at)],
                  ["Last seen", fmtDateTime(incident.evidence?.last_seen_at || incident.updated_at)],
                  ["Times detected", incident.evidence?.occurrences ?? 1],
                  ["Assigned to", incident.assigned_to || "nobody"],
                  ["Owner", incident.owner_id ? "your account" : "this computer (agent)"],
                ]} />
              </Part>

              {incident.ai_report && (
                <Part n="6" title="Analyst report">
                  <div className="whitespace-pre-wrap border-l-4 border-ink bg-paper px-4 py-3 text-[14px] leading-relaxed text-ink2">{incident.ai_report}</div>
                </Part>
              )}

              <Part n={incident.ai_report ? "7" : "6"} title="Notes">
                {incident.notes?.length ? (
                  <ol className="mb-3 space-y-2.5">
                    {[...incident.notes].reverse().map((n, i) => (
                      <li key={i} className="border-l-2 border-rule pl-3">
                        <p className="text-[14px] text-ink">{n.note}</p>
                        <p className="num mt-0.5 text-[11px] text-mute">{n.by} · {timeAgo(n.at)}</p>
                      </li>
                    ))}
                  </ol>
                ) : <p className="mb-3 text-[13.5px] text-mute">No notes yet. Write down what you did.</p>}
                <div className="flex gap-2">
                  <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={4000} placeholder="Write a note in the case file…"
                         onKeyDown={(e) => { if (e.key === "Enter" && note.trim()) act({ note: note.trim() }); }} className="field" />
                  <button className="btn-line" disabled={!note.trim() || busy} onClick={() => act({ note: note.trim() })}>File</button>
                </div>
              </Part>

              <section className="border-t border-rule pt-4">
                <button onClick={() => setShowRaw((v) => !v)} className="label hover:!text-ink">{showRaw ? "▾" : "▸"} Raw technical evidence</button>
                {showRaw && (
                  <pre className="mt-2 max-h-80 overflow-auto border border-rule bg-paper p-3 font-mono text-[11px] leading-relaxed text-ink2">
                    {JSON.stringify(incident.evidence, null, 2)}
                  </pre>
                )}
              </section>
            </div>
          )}
        </div>

        {incident && (
          <footer className="border-t-2 border-ink bg-sheet px-5 py-3">
            {error && <p className="mb-2 text-[12.5px] text-signal">{error}</p>}
            <div className="flex flex-wrap items-center gap-2">
              {status === "open" && <button className="btn-line" disabled={busy} onClick={() => act({ status: "acknowledged" })}>Watch <Kbd>a</Kbd></button>}
              {(status === "open" || status === "acknowledged") && (
                <button className="btn-ink" disabled={busy} onClick={() => act({ status: "resolved" })}>{busy ? <Spinner /> : "✓"} Captured <Kbd>r</Kbd></button>
              )}
              {status !== "false_positive" && status !== "resolved" && (
                <button className="btn-ghost" disabled={busy} onClick={() => act({ status: "false_positive" })}>Pardon <Kbd>f</Kbd></button>
              )}
              {(status === "resolved" || status === "false_positive") && <button className="btn-line" disabled={busy} onClick={() => act({ status: "open" })}>↺ Reopen</button>}
              <span className="flex-1" />
              {incident.assigned_to === email
                ? <button className="btn-ghost" disabled={busy} onClick={() => act({ assigned_to: null })}>Unassign me</button>
                : <button className="btn-ghost" disabled={busy} onClick={() => act({ assigned_to: email })}>Assign to me</button>}
            </div>
          </footer>
        )}
      </motion.aside>
    </div>
  );
}
