import { useState } from "react";
import { SEVERITY, SEVERITY_ORDER, shortDate } from "../lib/format.js";

/** 14-day activity as stacked columns with a hatched critical layer. */
export function ActivityStrip({ data = [], onPick }) {
  const [hover, setHover] = useState(null);
  const totals = data.map((d) => SEVERITY_ORDER.reduce((s, k) => s + (d[k] || 0), 0));
  const max = Math.max(4, ...totals);
  const H = 150;

  return (
    <div className="relative">
      <div className="flex items-end gap-[6px]" style={{ height: H }}>
        {data.map((d, i) => {
          const active = hover === i;
          return (
            <button key={d.date} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(i)}
                    onBlur={() => setHover(null)} onClick={() => onPick && onPick(d)}
                    className="group relative flex h-full flex-1 flex-col justify-end" aria-label={`${shortDate(d.date)}: ${totals[i]} detections`}>
              <span className={`absolute inset-0 ${active ? "bg-stripe" : ""}`} />
              {totals[i] === 0 ? (
                <span className="hatch-mute relative block h-[3px]" />
              ) : (
                [...SEVERITY_ORDER].reverse().map((k) => {
                  const v = d[k] || 0;
                  if (!v) return null;
                  return (
                    <span key={k} className={`relative block border-t border-paper ${k === "critical" ? "hatch" : ""}`}
                          style={{ height: `${(v / max) * (H - 8)}px`, background: k === "critical" ? undefined : SEVERITY[k].color, backgroundColor: k === "critical" ? "rgb(var(--signal) / .35)" : undefined }} />
                  );
                })
              )}
            </button>
          );
        })}
      </div>
      <div className="mt-2 flex gap-[6px] border-t border-ink pt-1.5">
        {data.map((d, i) => (
          <span key={d.date} className={`num flex-1 text-center text-[9.5px] ${hover === i ? "text-ink" : "text-mute"}`}>
            {i % 2 === 0 || i === data.length - 1 ? shortDate(d.date) : "·"}
          </span>
        ))}
      </div>
      {hover !== null && data[hover] && (
        <div className="pointer-events-none absolute -top-2 z-10 w-44 border border-ink bg-sheet p-2.5 shadow-[4px_4px_0_rgb(var(--ink)/.15)]"
             style={{ left: `clamp(0px, calc(${((hover + 0.5) / data.length) * 100}% - 88px), calc(100% - 176px))` }}>
          <p className="num mb-1 text-[11px] font-semibold text-ink">{shortDate(data[hover].date)} · {totals[hover]} total</p>
          {SEVERITY_ORDER.map((k) => (
            <p key={k} className="flex justify-between text-[12px] text-ink2">
              <span>{SEVERITY[k].label}</span><span className="num">{data[hover][k] || 0}</span>
            </p>
          ))}
        </div>
      )}
    </div>
  );
}

/** One horizontal band split by severity, with a legend table. Segments filter on click. */
export function SeverityBand({ counts = {}, onPick, label = "active" }) {
  const total = SEVERITY_ORDER.reduce((s, k) => s + (counts[k] || 0), 0);
  return (
    <div>
      <div className="flex h-8 border border-ink">
        {total === 0 ? (
          <span className="hatch-mute flex-1" />
        ) : SEVERITY_ORDER.map((k) => {
          const v = counts[k] || 0;
          if (!v) return null;
          return (
            <button key={k} onClick={() => onPick && onPick(k)} title={`${SEVERITY[k].label}: ${v}`}
                    className={`h-full border-r border-paper transition-opacity last:border-r-0 hover:opacity-80 ${k === "critical" ? "hatch" : ""}`}
                    style={{ width: `${(v / total) * 100}%`, background: k === "critical" ? undefined : SEVERITY[k].color, backgroundColor: k === "critical" ? "rgb(var(--signal) / .3)" : undefined }} />
          );
        })}
      </div>
      <div className="mt-3 grid grid-cols-4 gap-2">
        {SEVERITY_ORDER.map((k) => (
          <button key={k} onClick={() => onPick && onPick(k)} className="group border-l-2 pl-2 text-left" style={{ borderColor: SEVERITY[k].color }}>
            <span className="num block text-xl font-semibold text-ink group-hover:underline">{counts[k] || 0}</span>
            <span className="label">{SEVERITY[k].label}</span>
          </button>
        ))}
      </div>
      <p className="mt-2 text-[12px] text-mute">{total} {label} · click a band to see those cases</p>
    </div>
  );
}

/** A ledger of rows with dotted leaders and a hairline bar. */
export function TypeLedger({ rows = [], onPick }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <p className="py-4 text-sm text-mute">Nothing recorded yet.</p>;
  return (
    <ul className="space-y-3">
      {rows.map((r) => (
        <li key={r.key}>
          <button onClick={() => onPick && onPick(r.key)} className="group block w-full text-left">
            <span className="flex items-baseline gap-2 text-[14px]">
              <span className="text-ink group-hover:underline">{r.label}</span>
              <span className="flex-1 translate-y-[-3px] border-b border-dotted border-rule" />
              <span className="num font-semibold text-ink">{r.value}</span>
            </span>
            <span className="mt-1 block h-[3px] bg-stripe">
              <span className="block h-full bg-ink" style={{ width: `${(r.value / max) * 100}%` }} />
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}
