import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api.js";
import { SEVERITY, timeAgo, truncate } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { Icon } from "../components/Icons.jsx";
import { Card, RiskRing, ScoreBreakdown, SeverityBadge, Spinner } from "../components/ui.jsx";

const EXAMPLES = ["https://www.wikipedia.org", "http://paypa1-account-security-update.xyz/login", "https://github.com"];
const MAX_MB = 25;

const VERDICT = {
  low: { title: "No threats found", text: "Nothing suspicious turned up. Stay careful with anything you weren't expecting.", icon: "shieldCheck" },
  moderate: { title: "Suspicious", text: "Some warning signs were found. Verify the source before you trust this.", icon: "alert" },
  high: { title: "Dangerous", text: "Strong signs of malicious intent. Don't open it or enter any details.", icon: "alert" },
  critical: { title: "Dangerous. Do not open", text: "This is very likely malicious. Don't open it, and review the steps below.", icon: "alert" },
};

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function buildChecks(kind, r) {
  if (kind === "url") {
    return [
      { label: "Lookalike / typosquat check", ran: true },
      { label: "URL structure analysis", ran: true },
      { label: "Google Safe Browsing", ran: !!r.safe_browsing?.available, why: r.safe_browsing?.reason },
      { label: "Domain age (WHOIS)", ran: r.domain_age_days != null, why: "lookup unavailable" },
      { label: "DNS resolution", ran: !!r.dns_analysis?.available, why: r.dns_analysis?.reason },
      { label: "Machine-learning model", ran: !!r.ml_analysis?.available, why: r.ml_analysis?.reason },
    ];
  }
  const adv = r.advanced_analysis || {};
  return [
    { label: "SHA-256 fingerprint", ran: true },
    { label: "File type vs. extension", ran: true },
    { label: "Entropy (packing / encryption)", ran: true },
    { label: "Suspicious strings", ran: true },
    { label: "YARA malware rules", ran: !!adv.yara?.available, why: adv.yara?.reason },
    { label: "Windows executable analysis", ran: !!adv.pe_analysis?.is_pe, why: "not an executable" },
    { label: "VirusTotal reputation", ran: !!r.virustotal?.available, why: r.virustotal?.reason },
  ];
}

function ResultCard({ entry, onOpen }) {
  const { result: r, kind, exp, target } = entry;
  const level = r.risk_level;
  const sev = SEVERITY[level];
  const v = VERDICT[level];
  // Prefer the server's own list of which analyzers ran; fall back for older results.
  const checks = r.checks?.length
    ? r.checks.map((c) => ({ label: c.name, ran: c.ran, why: c.why }))
    : buildChecks(kind, r);
  const [copied, setCopied] = useState(false);

  return (
    <div className="card animate-fadeIn overflow-hidden">
      <div className="flex flex-wrap items-center gap-5 border-b p-5" style={{ borderColor: `${sev.color}33`, background: `linear-gradient(120deg, ${sev.color}14, transparent 70%)` }}>
        <RiskRing score={r.risk_score} level={level} size={84} />
        <div className="min-w-[220px] flex-1">
          <div className="mb-1 flex items-center gap-2"><SeverityBadge level={level} />{r.duplicate && <span className="rounded bg-raised px-1.5 py-0.5 text-[10px] text-mute">scanned before</span>}</div>
          <h3 className="text-lg font-semibold" style={{ color: level === "low" ? "#eef0f6" : sev.color }}>{v.title}</h3>
          <p className="mt-0.5 max-w-lg text-[13px] text-soft">{v.text}</p>
          <p className="mt-2 break-all font-mono text-xs text-mute">{target}</p>
        </div>
        <button className="btn-ghost shrink-0" onClick={() => onOpen(r.incident_id)}>Open incident <Icon name="arrowR" size={14} /></button>
      </div>

      <div className="grid gap-6 p-5 lg:grid-cols-2">
        <div className="space-y-5">
          <div>
            <h4 className="label mb-2 text-brand-soft">What we found</h4>
            {exp?.evidence_points?.length ? (
              <ul className="space-y-2">
                {exp.evidence_points.map((p, i) => (
                  <li key={i} className="flex gap-2.5 text-[13px] leading-relaxed text-soft">
                    <span className="mt-[7px] h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: sev.color }} />{p}
                  </li>
                ))}
              </ul>
            ) : <p className="text-[13px] text-mute">No warning signs found.</p>}
          </div>
          {exp && level !== "low" && (
            <div>
              <h4 className="label mb-2 text-sev-low">What you should do</h4>
              <ol className="space-y-1.5">
                {exp.what_to_do.map((a, i) => (
                  <li key={i} className="flex gap-2.5 text-[13px] text-ink">
                    <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-sev-low/15 text-[11px] font-bold text-sev-low">{i + 1}</span>{a}
                  </li>
                ))}
              </ol>
            </div>
          )}
          {r.signals?.length > 0 && (
            <div>
              <h4 className="label mb-2 text-brand-soft">How the score of {Math.round(r.risk_score)} was calculated</h4>
              <ScoreBreakdown signals={r.signals} level={level} />
            </div>
          )}
          {kind === "file" && (
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border border-line px-3 py-2"><p className="label mb-0.5">Entropy</p><p className="font-mono text-soft">{r.entropy} / 8</p></div>
              <div className="rounded-lg border border-line px-3 py-2"><p className="label mb-0.5">Detected type</p><p className="text-soft">{r.advanced_analysis?.file_signature?.type}</p></div>
              <button onClick={() => { navigator.clipboard?.writeText(r.sha256); setCopied(true); setTimeout(() => setCopied(false), 1500); }}
                      className="col-span-2 rounded-lg border border-line px-3 py-2 text-left transition hover:bg-hover" title="Copy SHA-256">
                <p className="label mb-0.5">SHA-256 {copied && <span className="ml-1 normal-case text-sev-low">copied</span>}</p>
                <p className="truncate font-mono text-[11px] text-soft">{r.sha256}</p>
              </button>
              {r.advanced_analysis?.authenticode?.available && (
                <div className="col-span-2 rounded-lg border border-line px-3 py-2">
                  <p className="label mb-0.5">Digital signature (verified by Windows)</p>
                  <p className="text-soft">
                    {r.advanced_analysis.authenticode.status === "NotSigned"
                      ? "Not signed"
                      : `${r.advanced_analysis.authenticode.status}${r.advanced_analysis.authenticode.signer ? ` · ${r.advanced_analysis.authenticode.signer}` : ""}`}
                  </p>
                </div>
              )}
            </div>
          )}
        </div>

        <div>
          <h4 className="label mb-2">Checks performed</h4>
          <ul className="divide-y divide-line rounded-lg border border-line">
            {checks.map((c) => (
              <li key={c.label} className="flex items-center gap-3 px-3.5 py-2.5 text-[13px]">
                <span className={`flex h-5 w-5 items-center justify-center rounded-full ${c.ran ? "bg-sev-low/15 text-sev-low" : "bg-raised text-faint"}`}>
                  <Icon name={c.ran ? "check" : "x"} size={12} strokeWidth={2.6} />
                </span>
                <span className={c.ran ? "text-ink" : "text-mute"}>{c.label}</span>
                {!c.ran && <span className="ml-auto truncate text-[11px] text-faint">{c.why || "unavailable"}</span>}
              </li>
            ))}
          </ul>
          <p className="mt-2.5 text-[11px] leading-relaxed text-faint">
            Checks marked unavailable were skipped (no API key or no network). A clean result is never proof of safety.
          </p>
        </div>
      </div>
    </div>
  );
}

export default function Scanner() {
  const { openIncident } = useApp();
  const [tab, setTab] = useState("url");
  const [url, setUrl] = useState("");
  const [file, setFile] = useState(null);
  const [drag, setDrag] = useState(false);
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState("");
  const [error, setError] = useState("");
  const [history, setHistory] = useState([]);
  const [active, setActive] = useState(null);
  const fileRef = useRef(null);

  // Rotating status text while a scan runs.
  useEffect(() => {
    if (!busy) return undefined;
    const steps = tab === "url"
      ? ["Parsing the address…", "Checking for lookalike domains…", "Looking up domain age and DNS…", "Running the ML model…", "Scoring the result…"]
      : ["Fingerprinting the file…", "Reading file type and strings…", "Running YARA malware rules…", "Inspecting executable imports…", "Scoring the result…"];
    let i = 0;
    setStep(steps[0]);
    const t = setInterval(() => { i = Math.min(i + 1, steps.length - 1); setStep(steps[i]); }, 1400);
    return () => clearInterval(t);
  }, [busy, tab]);

  async function finish(kind, target, run) {
    setBusy(true); setError(""); setActive(null);
    try {
      const result = await run();
      let exp = null;
      try { exp = (await api.incident(result.incident_id)).explanation; } catch { /* optional */ }
      const entry = { id: result.incident_id + Date.now(), kind, target, result, exp, at: new Date().toISOString() };
      setActive(entry);
      setHistory((h) => [entry, ...h].slice(0, 8));
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }

  const scanUrl = (e, value) => {
    e?.preventDefault();
    const target = (value ?? url).trim();
    if (!target || busy) return;
    if (value) setUrl(value);
    finish("url", target, () => api.scanUrl(target));
  };

  const scanFile = (f) => {
    if (!f || busy) return;
    if (f.size > MAX_MB * 1024 * 1024) { setError(`That file is ${fmtBytes(f.size)}. The limit is ${MAX_MB} MB.`); return; }
    if (f.size === 0) { setError("That file is empty."); return; }
    setFile(f);
    finish("file", f.name, () => api.scanFile(f));
  };

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_300px]">
      <div className="min-w-0 space-y-5">
        <Card>
          <div className="mb-5 inline-flex rounded-lg border border-line bg-canvas/60 p-0.5">
            {[["url", "link", "Link"], ["file", "file", "File"]].map(([k, icon, label]) => (
              <button key={k} onClick={() => { setTab(k); setError(""); }}
                      className={`flex items-center gap-2 rounded-md px-4 py-2 text-[13px] font-medium transition ${tab === k ? "bg-raised text-ink shadow-sm" : "text-mute hover:text-soft"}`}>
                <Icon name={icon} size={15} /> {label}
              </button>
            ))}
          </div>

          {tab === "url" ? (
            <div>
              <form onSubmit={scanUrl} className="flex gap-2.5">
                <div className="relative flex-1">
                  <Icon name="link" size={16} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-faint" />
                  <input value={url} onChange={(e) => setUrl(e.target.value)} autoFocus placeholder="Paste a link, e.g. https://example.com/login"
                         className="field h-12 pl-10 pr-3 text-sm" aria-label="URL to scan" />
                </div>
                <button className="btn-primary h-12 px-6 text-sm" disabled={!url.trim() || busy}>
                  {busy ? <Spinner /> : <Icon name="scan" size={16} />} Scan link
                </button>
              </form>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <span className="text-xs text-mute">Try:</span>
                {EXAMPLES.map((ex) => (
                  <button key={ex} onClick={() => scanUrl(null, ex)} disabled={busy}
                          className="rounded-full border border-line px-3 py-1 font-mono text-[11px] text-soft transition hover:border-brand/50 hover:text-ink disabled:opacity-50">
                    {truncate(ex.replace(/^https?:\/\//, ""), 34)}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div
              onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => { e.preventDefault(); setDrag(false); scanFile(e.dataTransfer.files?.[0]); }}
              onClick={() => !busy && fileRef.current?.click()}
              role="button" tabIndex={0} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && !busy && fileRef.current?.click()}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
                drag ? "border-brand bg-brand/10" : "border-line-strong hover:border-brand/50 hover:bg-raised/40"}`}
            >
              <input ref={fileRef} type="file" className="hidden" onChange={(e) => { scanFile(e.target.files?.[0]); e.target.value = ""; }} />
              <span className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-raised text-brand-soft"><Icon name="upload" size={22} /></span>
              <p className="text-sm font-semibold text-ink">{file && busy ? file.name : "Drop a file here, or click to browse"}</p>
              <p className="mt-1 text-xs text-mute">Analysed statically and never executed. Up to {MAX_MB} MB. Only the file's hash is sent to reputation services.</p>
            </div>
          )}

          {busy && (
            <div className="mt-5 flex animate-fadeIn items-center gap-3 rounded-lg border border-brand/30 bg-brand/10 px-4 py-3 text-[13px] text-brand-soft" aria-live="polite">
              <Spinner /> {step}
            </div>
          )}
          {error && (
            <div role="alert" className="mt-5 flex animate-fadeIn items-start gap-2.5 rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-4 py-3 text-[13px] text-sev-critical">
              <Icon name="alert" size={16} className="mt-px shrink-0" /> {error}
            </div>
          )}
        </Card>

        {active && <ResultCard entry={active} onOpen={openIncident} />}
      </div>

      <aside>
        <Card title="Recent scans" subtitle="This session" bodyClass="!px-0 !pb-2">
          {history.length === 0 ? (
            <p className="px-5 pb-4 text-xs leading-relaxed text-mute">Scans you run appear here. Every scan is also saved to Incidents.</p>
          ) : (
            <ul className="divide-y divide-line">
              {history.map((h) => (
                <li key={h.id}>
                  <button onClick={() => { setActive(h); setTab(h.kind); }} className={`flex w-full items-center gap-3 px-5 py-2.5 text-left transition hover:bg-hover/60 ${active?.id === h.id ? "bg-hover/60" : ""}`}>
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: SEVERITY[h.result.risk_level]?.color }} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-mono text-xs text-ink">{truncate(h.target, 30)}</span>
                      <span className="block text-[11px] text-mute">{SEVERITY[h.result.risk_level]?.label} · {timeAgo(h.at)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </aside>
    </div>
  );
}
