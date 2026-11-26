import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api.js";
import { SEVERITY, caseNo, fmtBytes, timeAgo, truncate } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { ChecksList, Empty, Facts, PageHead, Panel, RiskMeter, ScoreLedger, Spinner, Stamp } from "../components/ui.jsx";

const MAX_MB = 25;
const STAGES = [
  "Fingerprint (SHA-256, MD5, SHA-1)",
  "Real type vs. extension, filename tricks",
  "Your threat list & EICAR test",
  "Strings (ASCII + Windows UTF-16)",
  "YARA malware rules",
  "Program structure, imports, packers",
  "Digital signature (asked of Windows)",
  "Scripts, macros, PDF actions, archives",
  "Score & verdict",
];

const VERDICT = {
  low: "No warning signs. Stay careful with anything you were not expecting.",
  moderate: "Some warning signs. Check where it came from before you open it.",
  high: "Strong signs of malicious intent. Do not open it.",
  critical: "Almost certainly malicious. Do not open it; follow the instructions below.",
};

function Report({ entry, onOpen }) {
  const { result: r, exp, file } = entry;
  const s = SEVERITY[r.risk_level];
  const adv = r.advanced_analysis || {};
  const sig = adv.authenticode;
  const [copied, setCopied] = useState("");
  const copy = (k, v) => { navigator.clipboard?.writeText(v); setCopied(k); setTimeout(() => setCopied(""), 1400); };

  return (
    <section className="marks animate-rise border border-ink bg-sheet">
      <header className="flex flex-wrap items-center justify-between gap-2 px-5 py-2 font-mono text-[11px] uppercase tracking-[0.14em] text-paper" style={{ background: s.color }}>
        <span>Search report · {truncate(r.filename, 44)}</span>
        <span>{caseNo(r.incident_id)}{r.duplicate ? " · seen before" : ""}</span>
      </header>

      <div className="grid gap-8 p-6 md:grid-cols-[auto_1fr] md:items-center">
        <Stamp level={r.risk_level} />
        <div>
          <p className="display text-[26px] leading-tight text-ink">{VERDICT[r.risk_level]}</p>
          <div className="mt-4"><RiskMeter score={r.risk_score} level={r.risk_level} /></div>
        </div>
      </div>

      <div className="grid gap-8 border-t border-rule p-6 lg:grid-cols-[1.35fr_1fr]">
        <div className="space-y-6">
          <div>
            <h3 className="label mb-3 !text-ink">Findings and how they add up</h3>
            <ScoreLedger signals={r.signals || []} level={r.risk_level} total={r.risk_score} />
          </div>
          {exp && r.risk_level !== "low" && (
            <div>
              <h3 className="label mb-2 !text-ink">Instructions</h3>
              <ol className="space-y-1.5">
                {exp.what_to_do.map((a, i) => (
                  <li key={i} className="grid grid-cols-[1.6rem_1fr] text-[14.5px] text-ink">
                    <span className="display text-lg leading-none" style={{ color: s.color }}>{i + 1}</span>{a}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
        <div className="space-y-6">
          <div>
            <h3 className="label mb-3 !text-ink">Specimen</h3>
            <Facts rows={[
              ["Name", r.filename],
              ["Size", file ? fmtBytes(file.size) : null],
              ["Real type", adv.file_signature?.type],
              ["Entropy", `${r.entropy} / 8`],
              sig?.available ? ["Signature", sig.status === "Valid" ? `valid · ${sig.signer}` : sig.status === "NotSigned" ? "not signed" : sig.status] : null,
            ]} />
            <div className="mt-3 space-y-1">
              {["sha256", "md5", "sha1"].map((k) => r.hashes?.[k] && (
                <button key={k} onClick={() => copy(k, r.hashes[k])} className="group flex w-full items-baseline gap-2 text-left" title="Copy">
                  <span className="label w-14 shrink-0">{k}</span>
                  <span className="num truncate text-[11.5px] text-ink2 group-hover:text-ink">{r.hashes[k]}</span>
                  <span className="num shrink-0 text-[10px] text-safe">{copied === k ? "copied" : ""}</span>
                </button>
              ))}
            </div>
          </div>
          <div>
            <h3 className="label mb-3 !text-ink">Checks performed</h3>
            <ChecksList checks={r.checks || []} />
            <p className="mt-2 text-[11.5px] leading-relaxed text-mute">Struck-out checks did not apply or were unavailable. A clean result is never proof of safety.</p>
          </div>
          <button className="btn-line w-full" onClick={() => onOpen(r.incident_id)}>Open the case file →</button>
        </div>
      </div>
    </section>
  );
}

export default function FileScan() {
  const { openIncident } = useApp();
  const [drag, setDrag] = useState(false);
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState(0);
  const [error, setError] = useState("");
  const [active, setActive] = useState(null);
  const [log, setLog] = useState([]);
  const input = useRef(null);

  useEffect(() => {
    if (!busy) return undefined;
    setStage(0);
    const t = setInterval(() => setStage((s) => Math.min(s + 1, STAGES.length - 1)), 650);
    return () => clearInterval(t);
  }, [busy]);

  async function examine(f) {
    if (!f || busy) return;
    if (f.size === 0) { setError("That file is empty."); return; }
    if (f.size > MAX_MB * 1024 * 1024) { setError(`That file is ${fmtBytes(f.size)}; the limit is ${MAX_MB} MB.`); return; }
    setFile(f); setBusy(true); setError(""); setActive(null);
    try {
      const result = await api.scanFile(f);
      let exp = null;
      try { exp = (await api.incident(result.incident_id)).explanation; } catch { /* optional */ }
      const entry = { id: `${result.incident_id}-${Date.now()}`, result, exp, file: { name: f.name, size: f.size }, at: new Date().toISOString() };
      setActive(entry);
      setLog((l) => [entry, ...l].slice(0, 12));
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }

  return (
    <div>
      <PageHead no="03" title="Scan a file" kicker="Check a file before you open it. Sentinel examines it from top to bottom without ever running it; only its fingerprint (hash) is sent to outside reputation services." />

      <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-6">
          <div
            onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
            onDragLeave={() => setDrag(false)}
            onDrop={(e) => { e.preventDefault(); setDrag(false); examine(e.dataTransfer.files?.[0]); }}
            onClick={() => !busy && input.current?.click()}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && !busy && input.current?.click()}
            role="button" tabIndex={0} aria-label="Choose a file to examine"
            className={`relative cursor-pointer overflow-hidden border-2 border-dashed p-10 text-center transition-colors md:p-14 ${drag ? "border-signal bg-signal/5" : "border-ink hover:bg-stripe/50"}`}
          >
            <input ref={input} type="file" className="hidden" onChange={(e) => { examine(e.target.files?.[0]); e.target.value = ""; }} />
            {busy && <span className="pointer-events-none absolute inset-x-0 top-0 h-full animate-scan bg-gradient-to-b from-transparent via-signal/10 to-transparent" />}
            <p className="label">Drop a file here</p>
            <p className="display mt-3 text-[40px] leading-none text-ink md:text-[52px]">{busy ? `Searching ${truncate(file?.name, 26)}` : drag ? "Let go, I’ve got it" : "Drop a suspect file here"}</p>
            <p className="mt-4 text-[15px] text-ink2">{busy ? "Static analysis in progress…" : "or click to choose one · up to 25 MB · any type"}</p>
            <p className="mt-6 font-mono text-[11px] uppercase tracking-[0.14em] text-mute">programs · scripts · documents · PDFs · archives · images</p>
          </div>

          {busy && (
            <Panel title="What gets checked" note="Each check runs without opening the file">
              <ol className="grid gap-x-8 gap-y-1.5 sm:grid-cols-2">
                {STAGES.map((st, i) => (
                  <li key={st} className={`flex items-baseline gap-2 font-mono text-[12.5px] ${i < stage ? "text-ink" : i === stage ? "text-signal" : "text-mute"}`}>
                    <span className="w-4">{i < stage ? "✓" : i === stage ? <Spinner /> : "·"}</span>{st}
                  </li>
                ))}
              </ol>
            </Panel>
          )}

          {error && <p role="alert" className="border-l-4 border-signal bg-signal/10 px-4 py-3 text-[14px] text-signal">{error}</p>}
          {active && <Report entry={active} onOpen={openIncident} />}
        </div>

        <aside>
          <Panel title="Searched today" note="This session · every search also goes on the board" bodyClass="">
            {log.length === 0 ? (
              <Empty glyph="▢" title="No files yet" hint="Reports you produce here are listed for quick comparison." />
            ) : (
              <ul>
                {log.map((h) => {
                  const s = SEVERITY[h.result.risk_level];
                  return (
                    <li key={h.id}>
                      <button onClick={() => setActive(h)} className={`grid w-full grid-cols-[2.6rem_1fr] gap-3 border-b border-rule px-5 py-3 text-left hover:bg-stripe ${active?.id === h.id ? "bg-stripe" : ""}`}>
                        <span className="num text-lg font-semibold" style={{ color: s.color }}>{Math.round(h.result.risk_score)}</span>
                        <span className="min-w-0">
                          <span className="num block truncate text-[13px] text-ink">{h.file.name}</span>
                          <span className="block text-[11.5px] text-mute">{s.label} · {timeAgo(h.at)}</span>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </Panel>
        </aside>
      </div>
    </div>
  );
}
