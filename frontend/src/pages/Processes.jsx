import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api.js";
import { Empty, PageHead, Panel, SevTag, Skeleton, Spinner } from "../components/ui.jsx";

const LENSES = [
  ["Who started it", "Word, Excel, a PDF reader or a web server launching a shell is the classic way an attack begins."],
  ["What it was told to do", "Encoded commands are decoded and read. Download-and-run, backup deletion and password theft are named."],
  ["Where it runs from", "Programs living in Temp, Downloads or Public folders, or files with double extensions."],
  ["Whether it is who it claims", "A fake svchost.exe outside Windows, or a one-letter look-alike such as svch0st.exe."],
];

export default function Processes() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [auto, setAuto] = useState(true);
  const [filter, setFilter] = useState("");
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const [updated, setUpdated] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    try { setData(await api.processes()); setError(""); setUpdated(new Date()); }
    catch (e) { setError(e.message); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!auto) return undefined;
    const t = setInterval(load, 6000);
    return () => clearInterval(t);
  }, [auto, load]);

  const all = data?.processes || [];
  const flagged = all.filter((p) => p.status === "Suspicious");
  const f = filter.trim().toLowerCase();
  const rows = all.filter((p) => (!onlyFlagged || p.status === "Suspicious") && (!f || p.name.toLowerCase().includes(f) || String(p.pid).includes(f)));

  return (
    <div>
      <PageHead no="05" title="Programs" kicker="Every program running on this computer right now. Sentinel judges them by behaviour, not by name: PowerShell on its own is fine; Word quietly launching a hidden PowerShell is not.">
        <label className="flex cursor-pointer items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-ink2">
          <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} className="accent-[rgb(var(--ink))]" /> Live
        </label>
        <button className="btn-line" onClick={load} disabled={loading}>{loading ? <Spinner /> : "↻"} Refresh</button>
      </PageHead>

      <div className="mb-6 grid grid-cols-2 border-y-2 border-ink md:grid-cols-4">
        {[
          ["Programs running", data?.count],
          ["Flagged", data ? flagged.length : null, flagged.length ? "text-signal" : "text-safe"],
          ["Shown", data ? rows.length : null],
          ["Updated", updated ? updated.toLocaleTimeString() : "…"],
        ].map(([k, v, cls], i) => (
          <div key={k} className={`px-4 py-4 ${i ? "border-l border-rule" : ""}`}>
            <p className="label">{k}</p>
            <p className={`num mt-1 text-[30px] font-semibold leading-none ${cls || "text-ink"}`}>{v ?? "…"}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0">
          <div className="mb-3 flex flex-wrap items-center gap-3">
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name or PID…" className="field max-w-xs" aria-label="Filter programs" />
            <label className="flex cursor-pointer items-center gap-2 text-[14px] text-ink2">
              <input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} className="accent-[rgb(var(--ink))]" /> Only flagged
            </label>
          </div>
          {error && <p className="mb-3 border-l-4 border-signal px-3 py-2 text-[13px] text-signal">{error}</p>}
          <div className="overflow-x-auto border-t-2 border-ink">
            <table className="w-full min-w-[640px] text-left">
              <thead>
                <tr className="border-b border-ink">
                  {["Program", "PID", "CPU", "Memory", "Verdict"].map((h) => <th key={h} className="label px-3 py-2.5 !text-ink first:pl-0">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {data === null ? [0, 1, 2, 3, 4].map((i) => <tr key={i}><td colSpan={5} className="py-1.5"><Skeleton className="h-9" /></td></tr>)
                  : rows.length === 0 ? <tr><td colSpan={5}><Empty glyph={onlyFlagged ? "✓" : "?"} title={onlyFlagged ? "Nothing is flagged" : "No programs match"} hint={onlyFlagged ? "Every running program looks normal in context." : undefined} /></td></tr>
                  : rows.map((p) => {
                    const bad = p.status === "Suspicious";
                    return (
                      <tr key={p.pid} className={`border-b border-rule align-top ${bad ? "bg-signal/5" : "hover:bg-stripe/60"}`} style={bad ? { boxShadow: "inset 3px 0 0 rgb(var(--signal))" } : undefined}>
                        <td className="max-w-[340px] py-2.5 pr-3">
                          <p className={`num truncate text-[13.5px] ${bad ? "font-semibold text-ink" : "text-ink"}`}>{p.name}</p>
                          {p.reason && <p className="mt-0.5 text-[12.5px] leading-snug text-signal">{p.reason}</p>}
                        </td>
                        <td className="num px-3 py-2.5 text-[12px] text-mute">{p.pid}</td>
                        <td className="num px-3 py-2.5 text-[12px] text-ink2">{p.cpu}%</td>
                        <td className="num px-3 py-2.5 text-[12px] text-ink2">{p.memory_mb} MB</td>
                        <td className="px-3 py-2.5">{bad ? <SevTag level={p.risk_level} size="sm" /> : <span className="font-mono text-[11px] uppercase tracking-wider text-mute">normal</span>}</td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-[12px] text-mute">Shows flagged programs first, then the largest by memory (top 40).</p>
        </div>

        <aside className="space-y-6">
          <Panel title="How programs are judged" note="Four questions for every program">
            <ol className="space-y-4">
              {LENSES.map(([k, v], i) => (
                <li key={k} className="grid grid-cols-[1.8rem_1fr]">
                  <span className="display text-2xl leading-none text-signal">{i + 1}</span>
                  <span>
                    <span className="block font-semibold text-ink">{k}</span>
                    <span className="block text-[13px] leading-snug text-ink2">{v}</span>
                  </span>
                </li>
              ))}
            </ol>
            <p className="mt-4 border-t border-rule pt-3 text-[12.5px] leading-snug text-mute">
              Shells started by editors, terminals and script runners are treated as tooling, so their generic arguments count for less.
              Ransomware and credential theft always count in full.
            </p>
          </Panel>
        </aside>
      </div>
    </div>
  );
}
