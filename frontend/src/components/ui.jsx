import { useEffect, useState } from "react";
import { SEVERITY, STATUS } from "../lib/format.js";

/* ─── Small typographic pieces ─────────────────────────────────────────────── */

export function SevTag({ level, size = "md" }) {
  const s = SEVERITY[level] || SEVERITY.low;
  const pad = size === "sm" ? "px-1.5 py-[1px] text-[9.5px]" : "px-2 py-[3px] text-[10.5px]";
  return (
    <span className={`inline-flex items-center gap-1.5 border font-mono font-semibold uppercase tracking-[0.14em] ${pad}`}
          style={{ color: s.color, borderColor: s.color, background: s.tint }}>
      <span className="h-1.5 w-1.5" style={{ background: s.color }} />
      {s.label}
    </span>
  );
}

export function StatusTag({ status }) {
  const s = STATUS[status] || STATUS.open;
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] uppercase tracking-[0.12em] text-ink2">
      <span className="h-2 w-2 rounded-full border" style={{ borderColor: s.color, background: status === "open" ? s.color : "transparent" }} />
      {s.label}
    </span>
  );
}

/** Rubber-stamp verdict, slightly rotated. */
export function Stamp({ level, text, size = "lg" }) {
  const s = SEVERITY[level] || SEVERITY.low;
  const big = size === "lg";
  return (
    <span
      className={`inline-block w-max shrink-0 self-start justify-self-start animate-stampIn border-[3px] font-mono font-semibold uppercase ${big ? "px-4 py-1.5 text-xl tracking-[0.22em]" : "px-2.5 py-1 text-xs tracking-[0.18em]"}`}
      style={{ color: s.color, borderColor: s.color, transform: "rotate(-4deg)", boxShadow: `inset 0 0 0 1px ${s.color}`, opacity: 0.92 }}
    >
      {text || s.word}
    </span>
  );
}

export function Kbd({ children }) {
  return <kbd className="border border-rule bg-paper px-1.5 py-[1px] font-mono text-[10px] text-ink2">{children}</kbd>;
}

const FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
export function Spinner({ className = "" }) {
  const [i, setI] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setI((x) => (x + 1) % FRAMES.length), 80);
    return () => clearInterval(t);
  }, []);
  return <span className={`inline-block w-3 font-mono ${className}`} aria-label="Working">{FRAMES[i]}</span>;
}

export function Skeleton({ className = "" }) {
  return <div className={`skeleton ${className}`} />;
}

/* ─── Layout pieces ────────────────────────────────────────────────────────── */

/** Page header: section number, serif title, one-line purpose. */
export function PageHead({ no, title, kicker, children }) {
  return (
    <header className="mb-9 grid gap-4 border-b border-ink pb-6 md:grid-cols-[1fr_auto] md:items-end">
      <div>
        <p className="label mb-2 animate-rise">§ {no}</p>
        <h1 className="display animate-rise text-[44px] font-[560] leading-[0.95] tracking-[-0.03em] text-ink [animation-delay:60ms] md:text-[60px]">{title}</h1>
        {kicker && <p className="mt-3 max-w-2xl animate-rise text-[16px] leading-relaxed text-ink2 [animation-delay:140ms]">{kicker}</p>}
      </div>
      {children && <div className="flex animate-rise flex-wrap items-center gap-2 [animation-delay:200ms]">{children}</div>}
    </header>
  );
}

/** A bordered sheet with a labelled header strip. */
export function Panel({ title, note, action, children, className = "", bodyClass = "p-5", marks = false }) {
  return (
    <section className={`sheet min-w-0 ${marks ? "marks" : ""} ${className}`}>
      {(title || action) && (
        <header className="flex items-center justify-between gap-3 border-b border-rule px-5 py-2.5">
          <div className="min-w-0">
            <h2 className="label !text-ink">{title}</h2>
            {note && <p className="mt-0.5 truncate text-[12.5px] text-mute">{note}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function Empty({ title, hint, action, glyph = "∅" }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      <span className="display mb-3 text-5xl text-rule">{glyph}</span>
      <p className="display text-xl text-ink">{title}</p>
      {hint && <p className="mt-1.5 max-w-sm text-[13.5px] leading-relaxed text-mute">{hint}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

/** Text tabs: "Open 4 / Acknowledged 0 / ..." with an ink underline. */
export function TextTabs({ options, value, onChange }) {
  return (
    <div className="flex flex-wrap items-center gap-x-1 gap-y-2" role="tablist">
      {options.map((o, i) => {
        const on = o.value === value;
        return (
          <span key={o.value} className="flex items-center">
            {i > 0 && <span className="mx-2 text-rule">/</span>}
            <button role="tab" aria-selected={on} onClick={() => onChange(o.value)}
                    className={`border-b-2 pb-0.5 text-[14px] transition-colors ${on ? "border-ink font-semibold text-ink" : "border-transparent text-mute hover:text-ink"}`}>
              {o.label}
              {o.count !== undefined && <sup className={`num ml-1 text-[10px] ${on ? "text-signal" : ""}`}>{o.count}</sup>}
            </button>
          </span>
        );
      })}
    </div>
  );
}

/* ─── Risk instruments ─────────────────────────────────────────────────────── */

/** A ruler from 0 to 100 with the three thresholds marked and a pointer at the score. */
export function RiskMeter({ score = 0, level = "low", compact = false }) {
  const s = SEVERITY[level] || SEVERITY.low;
  const pct = Math.max(0, Math.min(100, score));
  return (
    <div className="w-full">
      <div className="flex items-end justify-between">
        <span className="label">Risk score</span>
        <span className="num leading-none" style={{ color: s.color }}>
          <span className={compact ? "text-2xl font-semibold" : "text-4xl font-semibold"}>{Math.round(score)}</span>
          <span className="text-xs text-mute"> /100</span>
        </span>
      </div>
      <div className="relative mt-2 h-3 border border-ink bg-paper">
        <div className="absolute inset-y-0 left-0" style={{ width: `${pct}%`, background: s.color, transition: "width .7s cubic-bezier(.2,.7,.2,1)" }} />
        {[25, 55, 80].map((t) => (
          <span key={t} className="absolute inset-y-0 w-px bg-ink/60" style={{ left: `${t}%` }} />
        ))}
        <span className="absolute -top-[7px] h-0 w-0 border-x-[5px] border-t-[6px] border-x-transparent"
              style={{ left: `calc(${pct}% - 5px)`, borderTopColor: "rgb(var(--ink))", transition: "left .7s cubic-bezier(.2,.7,.2,1)" }} />
      </div>
      {!compact && (
        <div className="relative mt-1 h-4 font-mono text-[9.5px] uppercase tracking-wider text-mute">
          <span className="absolute left-0">clear</span>
          <span className="absolute" style={{ left: "25%" }}>│ moderate</span>
          <span className="absolute" style={{ left: "55%" }}>│ high</span>
          <span className="absolute" style={{ left: "80%" }}>│ critical</span>
        </div>
      )}
    </div>
  );
}

const CATEGORY = {
  reputation: "reputation", local_intel: "threat list", structure: "structure", rules: "malware rule",
  strings: "strings", script: "script", document: "document", executable: "program", indicators: "indicators",
  entropy: "entropy", embedded: "hidden payload", brand: "impersonation", lexical: "address", live_page: "page",
  tls: "certificate", redirects: "redirects", age: "domain age", ml: "ml model", dns: "dns", transport: "encryption",
  chain: "process chain", cmdline: "command line", path: "location", identity: "identity", port: "port",
  context: "context", behaviour: "behaviour",
};

/** Score ledger: each finding with dotted leaders to its points, then context. */
export function ScoreLedger({ signals = [], level = "low", total }) {
  const risk = signals.filter((s) => s.points > 0);
  const info = signals.filter((s) => !(s.points > 0));
  const s = SEVERITY[level] || SEVERITY.low;
  if (!risk.length && !info.length) return <p className="text-sm text-mute">No findings recorded.</p>;
  return (
    <div>
      {risk.length > 0 && (
        <ol className="space-y-2.5">
          {risk.map((sig, i) => (
            <li key={sig.id} className="grid grid-cols-[1.6rem_1fr_auto] items-baseline gap-x-2">
              <span className="num text-[11px] text-mute">{String(i + 1).padStart(2, "0")}</span>
              <span className="flex min-w-0 items-baseline gap-2">
                <span className="text-[14px] leading-snug text-ink">{sig.text}</span>
                <span className="hidden flex-1 translate-y-[-3px] border-b border-dotted border-rule sm:block" />
              </span>
              <span className="num text-[13px] font-semibold" style={{ color: s.color }}>
                +{sig.points}
                {sig.mitigated && <span className="ml-1 text-[10px] font-normal text-safe line-through decoration-1">{sig.raw_points}</span>}
              </span>
              <span />
              <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-mute">{CATEGORY[sig.category] || sig.category}</span>
            </li>
          ))}
        </ol>
      )}
      {total !== undefined && (
        <div className="mt-3 flex items-baseline justify-between border-t-2 border-ink pt-2">
          <span className="label !text-ink">Total (capped per category, max 100)</span>
          <span className="num text-lg font-semibold" style={{ color: s.color }}>{Math.round(total)}</span>
        </div>
      )}
      {risk.some((r) => r.mitigated) && (
        <p className="mt-2 text-[12px] leading-relaxed text-mute">
          Struck-through values were reduced by a verified digital signature or a well-known site. Reputation and
          your own threat list are never reduced.
        </p>
      )}
      {info.length > 0 && (
        <div className="mt-4 border-t border-dashed border-rule pt-3">
          <p className="label mb-1.5">Context, not counted</p>
          <ul className="space-y-1">
            {info.map((sig) => (
              <li key={sig.id} className="text-[13px] leading-snug text-mute">— {sig.text}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** "Checks performed" list: what actually ran, honestly. */
export function ChecksList({ checks = [] }) {
  return (
    <ul className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
      {checks.map((c) => (
        <li key={c.name || c.label} className="flex items-baseline gap-2 text-[13px]">
          <span className={`num w-4 shrink-0 text-center ${c.ran ? "text-safe" : "text-mute"}`}>{c.ran ? "✓" : "–"}</span>
          <span className={c.ran ? "text-ink" : "text-mute line-through decoration-rule"}>{c.name || c.label}</span>
          {!c.ran && c.why && <span className="truncate text-[11px] text-mute">({c.why})</span>}
        </li>
      ))}
    </ul>
  );
}

/** Two-column fact table with dotted leaders. */
export function Facts({ rows }) {
  return (
    <dl className="space-y-1.5">
      {rows.filter(Boolean).map(([k, v]) => (
        <div key={k} className="flex items-baseline gap-2 text-[13.5px]">
          <dt className="shrink-0 text-mute">{k}</dt>
          <span className="flex-1 translate-y-[-3px] border-b border-dotted border-rule" />
          <dd className="num min-w-0 max-w-[65%] break-all text-right text-ink">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}
