import { useEffect, useState } from "react";
import { api } from "../lib/api.js";
import { SEVERITY, caseNo, timeAgo, truncate } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { ChecksList, Empty, Facts, PageHead, Panel, RiskMeter, ScoreLedger, Spinner, Stamp } from "../components/ui.jsx";

const EXAMPLES = [
  "https://www.wikipedia.org",
  "http://paypal-login.test/verify",
  "http://paypal.com@login-check.test/x",
  "https://github.com/opencode-ai/opencode",
];

/** Split a URL into labelled parts and show which part decides who owns the site. */
function Anatomy({ url, facts, impersonates }) {
  let u;
  try { u = new URL(url); } catch { return <p className="num break-all text-ink">{url}</p>; }
  const host = u.hostname;
  const reg = facts?.registered_domain || host;
  const sub = host.endsWith(reg) ? host.slice(0, Math.max(0, host.length - reg.length - 1)) : "";
  const parts = [
    { text: `${u.protocol}//`, label: "scheme", tone: u.protocol === "http:" ? "warn" : "plain" },
    u.username ? { text: `${decodeURIComponent(u.username)}${u.password ? ":***" : ""}@`, label: "decoy before @", tone: "danger" } : null,
    sub ? { text: `${sub}.`, label: "subdomain", tone: impersonates ? "warn" : "plain" } : null,
    { text: reg, label: "real owner", tone: "owner" },
    u.port ? { text: `:${u.port}`, label: "port", tone: "warn" } : null,
    u.pathname && u.pathname !== "/" ? { text: u.pathname, label: "path", tone: "plain" } : null,
    u.search ? { text: u.search, label: "query", tone: "plain" } : null,
  ].filter(Boolean);
  const color = { danger: "rgb(var(--signal))", warn: "rgb(var(--high))", owner: "rgb(var(--ink))", plain: "rgb(var(--mute))" };

  return (
    <div>
      <div className="flex flex-wrap items-start gap-y-4 overflow-x-auto pb-1">
        {parts.map((p, i) => (
          <span key={i} className="flex flex-col">
            <span className={`num whitespace-pre text-[19px] md:text-[22px] ${p.tone === "owner" ? "bg-ink px-1 font-semibold text-paper" : "text-ink"}`}>{truncate(p.text, 48)}</span>
            <span className="mt-1 border-t-2 pt-1 font-mono text-[9.5px] uppercase tracking-[0.14em]" style={{ borderColor: color[p.tone], color: color[p.tone] }}>{p.label}</span>
          </span>
        ))}
      </div>
      <p className="mt-4 text-[14px] text-ink2">
        A browser sends you to <b className="num text-ink">{reg}</b>. Everything to the left of it can be made up by anyone.
        {impersonates && <span className="text-signal"> This address borrows the name “{impersonates}”, but {reg} does not belong to {impersonates}.</span>}
        {u.username && <span className="text-signal"> The text before “@” is ignored by browsers and only there to fool you.</span>}
      </p>
    </div>
  );
}

function Route({ live, url }) {
  if (!live) return null;
  const chain = live.chain || [];
  if (!chain.length) {
    return <p className="text-[14px] text-mute">Not fetched{live.reason ? `: ${live.reason}` : ""}.</p>;
  }
  return (
    <ol className="relative space-y-0">
      {chain.map((h, i) => {
        const final = i === chain.length - 1;
        const bad = h.blocked || h.error || (h.status && h.status >= 400);
        return (
          <li key={i} className="grid grid-cols-[2rem_1fr] gap-3">
            <span className="flex flex-col items-center">
              <span className={`flex h-7 w-7 items-center justify-center border-2 font-mono text-[11px] font-semibold ${bad ? "border-signal text-signal" : final ? "border-ink bg-ink text-paper" : "border-ink text-ink"}`}>{i + 1}</span>
              {!final && <span className="w-px flex-1 bg-ink" style={{ minHeight: 22 }} />}
            </span>
            <span className="min-w-0 pb-4">
              <span className="num block break-all text-[13.5px] text-ink">{truncate(h.url, 90)}</span>
              <span className="mt-0.5 block font-mono text-[11px] uppercase tracking-wider text-mute">
                {h.blocked ? <span className="text-signal">not fetched · {h.blocked}</span>
                  : h.error ? <span className="text-signal">failed · {h.error}</span>
                  : h.location ? <>HTTP {h.status} · redirects ↓</>
                  : <>HTTP {h.status} · {live.download ? "serves a file download" : (live.content_type || "page").split(";")[0]}</>}
              </span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}

function Report({ entry, onOpen }) {
  const r = entry.result;
  const s = SEVERITY[r.risk_level];
  const live = r.live_analysis || {};
  const tls = live.tls && !live.tls.error ? live.tls : null;
  const page = live.page;
  const facts = r.structure_analysis?.facts || {};
  const ml = r.ml_analysis;

  return (
    <section className="marks animate-rise border border-ink bg-sheet">
      <header className="flex items-center justify-between px-5 py-2 font-mono text-[11px] uppercase tracking-[0.14em] text-paper" style={{ background: s.color }}>
        <span>Link report</span><span>{caseNo(r.incident_id)}</span>
      </header>
      <div className="grid gap-8 p-6 md:grid-cols-[auto_1fr] md:items-center">
        <Stamp level={r.risk_level} text={r.risk_level === "low" ? "NO SIGNS" : undefined} />
        <RiskMeter score={r.risk_score} level={r.risk_level} />
      </div>

      <div className="border-t border-rule p-6">
        <h3 className="label mb-4 !text-ink">Anatomy of the address</h3>
        <Anatomy url={r.url} facts={facts} impersonates={facts.impersonates} />
      </div>

      <div className="grid gap-8 border-t border-rule p-6 lg:grid-cols-[1.35fr_1fr]">
        <div className="space-y-7">
          <div>
            <h3 className="label mb-3 !text-ink">Findings and how they add up</h3>
            <ScoreLedger signals={r.signals || []} level={r.risk_level} total={r.risk_score} />
          </div>
          <div>
            <h3 className="label mb-3 !text-ink">Route taken</h3>
            <Route live={live} url={r.url} />
          </div>
        </div>
        <div className="space-y-7">
          <div>
            <h3 className="label mb-3 !text-ink">Background</h3>
            <Facts rows={[
              ["Owner domain", facts.registered_domain],
              ["Domain age", r.domain_age_days != null ? `${r.domain_age_days} days` : "unknown"],
              ["Google Safe Browsing", r.safe_browsing?.available ? (r.safe_browsing.flagged ? "LISTED" : "not listed") : "not configured"],
              ["ML model", ml?.available ? `${Math.round(ml.malicious_probability * 100)}% malicious` : "unavailable"],
              ["DNS", r.dns_analysis?.available ? (r.dns_analysis.resolves ? "resolves" : "does not resolve") : "unavailable"],
            ]} />
          </div>
          {tls && (
            <div>
              <h3 className="label mb-3 !text-ink">Certificate</h3>
              <Facts rows={[
                ["Issued to", tls.subject || "—"],
                ["Issued by", tls.issuer],
                ["Age", `${tls.age_days} days`],
                ["Trusted", tls.self_signed ? "self-signed" : tls.trusted ? "yes" : "no"],
                ["Matches site", tls.hostname_match ? "yes" : "NO"],
                ["Expired", tls.expired ? "YES" : "no"],
              ]} />
            </div>
          )}
          {page && (
            <div>
              <h3 className="label mb-3 !text-ink">On the page</h3>
              <Facts rows={[
                ["Title", page.title || "—"],
                ["Password fields", page.password_inputs],
                ["Forms", page.form_count],
                ["Forms sending elsewhere", page.cross_domain_forms?.length || 0],
                ["Hidden frames", page.hidden_iframes],
                ["Obfuscated script", page.obfuscated_js ? "yes" : "no"],
              ]} />
            </div>
          )}
          <div>
            <h3 className="label mb-3 !text-ink">Checks performed</h3>
            <ChecksList checks={r.checks || []} />
          </div>
          <button className="btn-line w-full" onClick={() => onOpen(r.incident_id)}>Open the case file →</button>
        </div>
      </div>
    </section>
  );
}

export default function LinkCheck() {
  const { openIncident } = useApp();
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [active, setActive] = useState(null);
  const [log, setLog] = useState([]);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    if (!busy) return undefined;
    const start = Date.now();
    const t = setInterval(() => setElapsed(Math.floor((Date.now() - start) / 1000)), 250);
    return () => clearInterval(t);
  }, [busy]);

  async function inspect(e, value) {
    e?.preventDefault();
    const target = (value ?? url).trim();
    if (!target || busy) return;
    if (value) setUrl(value);
    setBusy(true); setError(""); setActive(null); setElapsed(0);
    try {
      const result = await api.scanUrl(target);
      const entry = { id: `${result.incident_id}-${Date.now()}`, result, at: new Date().toISOString() };
      setActive(entry);
      setLog((l) => [entry, ...l].slice(0, 12));
    } catch (err) { setError(err.message); }
    finally { setBusy(false); }
  }

  return (
    <div>
      <PageHead no="04" title="Check a link" kicker="Paste a link before you click it. Sentinel takes the address apart to see who really owns it, follows where it leads, checks its certificate and reads the page, all without opening it in your browser." />

      <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-6">
          <form onSubmit={inspect} className="border-2 border-ink bg-sheet">
            <label htmlFor="link-input" className="label block border-b border-rule px-4 py-2">Link to check</label>
            <div className="flex flex-col sm:flex-row">
              <input id="link-input" value={url} onChange={(e) => setUrl(e.target.value)} autoFocus spellCheck={false}
                     placeholder="https://example.com/login" className="num min-w-0 flex-1 bg-transparent px-4 py-4 text-[18px] text-ink placeholder:text-mute/60 focus:outline-none" />
              <button className="btn-ink !border-0 !px-8 !py-4 !text-[13px]" disabled={!url.trim() || busy}>
                {busy ? <><Spinner /> {elapsed}s</> : "Inspect →"}
              </button>
            </div>
          </form>
          <div className="flex flex-wrap items-baseline gap-2">
            <span className="label">Try</span>
            {EXAMPLES.map((ex) => (
              <button key={ex} onClick={() => inspect(null, ex)} disabled={busy}
                      className="num border border-rule px-2 py-1 text-[12px] text-ink2 hover:border-ink hover:text-ink disabled:opacity-40">
                {truncate(ex.replace(/^https?:\/\//, ""), 36)}
              </button>
            ))}
          </div>
          {busy && (
            <p className="font-mono text-[12.5px] text-ink2">
              <Spinner /> Taking the address apart · checking reputation and domain age · following redirects · reading the certificate…
            </p>
          )}
          {error && <p role="alert" className="border-l-4 border-signal bg-signal/10 px-4 py-3 text-[14px] text-signal">{error}</p>}
          {active && <Report entry={active} onOpen={openIncident} />}
          {!active && !busy && (
            <p className="border-l-2 border-rule pl-4 text-[13.5px] leading-relaxed text-mute">
              The live part of the check contacts the site from this computer, through strict safeguards: only public addresses,
              standard ports, five redirects at most, and the page is read as text, never run. Turn it off with
              <span className="num"> URL_DEEP_SCAN=false</span>.
            </p>
          )}
        </div>

        <aside>
          <Panel title="Strangers checked" note="This session" bodyClass="">
            {log.length === 0 ? <Empty glyph="↗" title="No links yet" hint="Every inspection is also filed as a case." /> : (
              <ul>
                {log.map((h) => {
                  const s = SEVERITY[h.result.risk_level];
                  return (
                    <li key={h.id}>
                      <button onClick={() => setActive(h)} className={`grid w-full grid-cols-[2.6rem_1fr] gap-3 border-b border-rule px-5 py-3 text-left hover:bg-stripe ${active?.id === h.id ? "bg-stripe" : ""}`}>
                        <span className="num text-lg font-semibold" style={{ color: s.color }}>{Math.round(h.result.risk_score)}</span>
                        <span className="min-w-0">
                          <span className="num block truncate text-[12.5px] text-ink">{h.result.url}</span>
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
