import { AnimatePresence, motion } from "framer-motion";
import { useApp } from "../state/AppState.jsx";
import { SEVERITY, caseNo, truncate, typeLabel } from "../lib/format.js";
import { POSTER_WORD, Seal } from "./Western.jsx";

const EASE = [0.16, 1, 0.3, 1];

/** A dispatch from the marshal: a compact wanted notice that springs in from the corner. */
function Dispatch({ toast, more, onOpen, onClose }) {
  const a = toast.alert;
  const level = a.risk_level || "high";
  const s = SEVERITY[level] || SEVERITY.high;
  const tone = level === "low" ? "rgb(var(--safe))" : s.color;
  return (
    <motion.div layout
                initial={{ opacity: 0, x: 60, scale: 0.96 }} animate={{ opacity: 1, x: 0, scale: 1 }} exit={{ opacity: 0, x: 40, scale: 0.97 }}
                transition={{ type: "spring", stiffness: 300, damping: 30 }}
                className="marks pointer-events-auto relative w-[380px] max-w-[calc(100vw-2rem)] overflow-hidden border border-ink bg-sheet shadow-[0_30px_70px_-30px_rgb(0_0_0/.55)]">
      {/* severity rail with a draining timer */}
      <div className="absolute inset-y-0 left-0 w-[3px]" style={{ background: tone }} />
      <div className="flex items-center justify-between border-b border-rule px-4 py-1.5 pl-5">
        <span className="label flex items-center gap-2">
          <span className="h-1.5 w-1.5 animate-blink rounded-full" style={{ background: tone }} />
          Dispatch from the marshal
        </span>
        <button onClick={onClose} className="label hover:!text-ink" aria-label="Dismiss">✕</button>
      </div>
      <button onClick={onOpen} className="grid w-full grid-cols-[auto_1fr] gap-4 px-4 py-3.5 pl-5 text-left">
        <Seal type={a.incident_type} level={level} size={64} />
        <span className="min-w-0">
          <span className="flex items-baseline gap-2">
            <span className="display text-[26px] font-[620] uppercase leading-none tracking-[0.03em]" style={{ color: tone }}>{POSTER_WORD[level]}</span>
            <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em]" style={{ color: tone }}>{s.label} · {Math.round(a.risk_score || 0)}</span>
          </span>
          <span className="num mt-1 block truncate text-[13px] font-semibold text-ink" title={a.target}>{truncate(a.target, 40)}</span>
          <span className="mt-0.5 block text-[12.5px] leading-snug text-ink2">{truncate(a.explanation?.what_happened || a.reasoning || typeLabel(a), 120)}</span>
        </span>
      </button>
      <div className="flex items-center gap-2 border-t border-rule px-4 py-2 pl-5">
        <button className="btn-ink !px-3 !py-1.5 !text-[10.5px]" onClick={onOpen}>Open case file</button>
        <button className="btn-ghost !px-3 !py-1.5 !text-[10.5px]" onClick={onClose}>Later</button>
        <span className="flex-1" />
        <span className="num text-[10.5px] text-mute">{more > 0 ? `+${more} more · ` : ""}{caseNo(a.id)}</span>
      </div>
    </motion.div>
  );
}

export default function Toasts() {
  const { toasts, dismissToast, openIncident } = useApp();
  const alerts = toasts.filter((t) => t.kind === "alert");
  const notes = toasts.filter((t) => t.kind !== "alert");
  const lead = alerts[0];

  return (
    <>
      {/* Plain notes sit bottom-left so they never cover a dispatch. */}
      <div className="pointer-events-none fixed bottom-4 left-4 z-[70] flex max-w-[calc(100vw-2rem)] flex-col gap-2" aria-live="polite">
        <AnimatePresence>
          {notes.map((t) => (
            <motion.div key={t.id} layout
                        initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 8 }}
                        transition={{ duration: 0.45, ease: EASE }}
                        className="pointer-events-auto max-w-[380px] border border-ink bg-ink px-4 py-2.5 text-[14px] text-paper shadow-[0_20px_50px_-24px_rgb(0_0_0/.6)]">
              {t.message}
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
      <div className="pointer-events-none fixed bottom-4 right-4 z-[70] flex flex-col items-end gap-3" aria-live="assertive">
        <AnimatePresence mode="popLayout">
          {lead && (
            <Dispatch key={lead.id} toast={lead} more={alerts.length - 1}
                      onOpen={() => { openIncident(lead.alert.id); dismissToast(lead.id); }}
                      onClose={() => dismissToast(lead.id)} />
          )}
        </AnimatePresence>
      </div>
    </>
  );
}
