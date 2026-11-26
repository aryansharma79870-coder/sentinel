import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api.js";
import { useApp } from "../state/AppState.jsx";
import { Icon } from "../components/Icons.jsx";
import { Card, EmptyState, SeverityBadge, Skeleton, Spinner } from "../components/ui.jsx";

const DEMO = [
  { type: "process", label: "Suspicious program", icon: "cpu", hint: "Word launches PowerShell" },
  { type: "network", label: "Suspicious connection", icon: "network", hint: "Outbound to port 4444" },
  { type: "file", label: "Disguised file", icon: "file", hint: "invoice.pdf.exe" },
  { type: "url", label: "Phishing link", icon: "globe", hint: "Lookalike PayPal login" },
];

function Stat({ icon, label, value, tone }) {
  return (
    <div className="card flex items-center gap-3.5 p-4">
      <span className="flex h-10 w-10 items-center justify-center rounded-xl" style={{ background: `${tone}1a`, color: tone }}><Icon name={icon} size={19} /></span>
      <div>
        <p className="label">{label}</p>
        <p className="mt-0.5 text-xl font-semibold text-ink">{value ?? "–"}</p>
      </div>
    </div>
  );
}

export default function Monitoring() {
  const { pushToast } = useApp();
  const [procs, setProcs] = useState(null);
  const [conns, setConns] = useState(null);
  const [error, setError] = useState("");
  const [auto, setAuto] = useState(true);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState("");
  const [updated, setUpdated] = useState(null);
  const [simBusy, setSimBusy] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [p, c] = await Promise.all([api.processes(), api.network()]);
      setProcs(p); setConns(c); setError(""); setUpdated(new Date());
    } catch (e) { setError(e.message); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!auto) return undefined;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [auto, load]);

  async function simulate(type) {
    setSimBusy(type);
    try {
      await api.simulate(type);
      pushToast({ message: "Demo detection created. It is clearly labelled [SIMULATED] in Incidents." });
    } catch (e) { pushToast({ message: e.message }); }
    finally { setSimBusy(""); }
  }

  const f = filter.trim().toLowerCase();
  const pList = (procs?.processes || []).filter((p) => !f || p.name.toLowerCase().includes(f) || String(p.pid).includes(f));
  const cList = (conns?.connections || []).filter((c) => !f || c.remote_addr.includes(f) || String(c.pid).includes(f));
  const flaggedProcs = (procs?.processes || []).filter((p) => p.status === "Suspicious").length;
  const flaggedConns = (conns?.connections || []).filter((c) => c.suspicious).length;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat icon="cpu" label="Programs running" value={procs?.count} tone="#6d6af8" />
        <Stat icon="alert" label="Flagged programs" value={procs ? flaggedProcs : null} tone={flaggedProcs ? "#f43f5e" : "#34d399"} />
        <Stat icon="network" label="Active connections" value={conns?.count} tone="#0ea5e9" />
        <Stat icon="alert" label="Flagged connections" value={conns ? flaggedConns : null} tone={flaggedConns ? "#f43f5e" : "#34d399"} />
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full sm:w-72">
          <Icon name="search" size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
          <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name, PID or address…" className="field h-9 pl-9 pr-3 text-[13px]" aria-label="Filter" />
        </div>
        <span className="flex-1" />
        <span className="text-xs text-mute">{updated ? `Updated ${updated.toLocaleTimeString()}` : "Loading…"}</span>
        <label className="flex cursor-pointer items-center gap-2 text-xs text-soft">
          <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} className="h-3.5 w-3.5 accent-[#6d6af8]" /> Auto-refresh (5s)
        </label>
        <button className="btn-ghost h-9" onClick={load} disabled={loading}>{loading ? <Spinner size={14} /> : <Icon name="refresh" size={15} />} Refresh</button>
      </div>

      {error && <div role="alert" className="rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-4 py-3 text-[13px] text-sev-critical">{error}</div>}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
        <Card title="Running programs" subtitle="Flagged programs and top memory users first" bodyClass="!px-0 !pb-0">
          <div className="max-h-[440px] overflow-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="sticky top-0 bg-surface"><tr className="border-b border-line">
                {["Program", "PID", "CPU", "Memory", "Status"].map((h) => <th key={h} className="label px-4 py-2.5 font-semibold first:pl-5">{h}</th>)}
              </tr></thead>
              <tbody>
                {procs === null ? [0, 1, 2, 3].map((i) => <tr key={i}><td colSpan={5} className="px-5 py-1.5"><Skeleton className="h-8" /></td></tr>)
                  : pList.length === 0 ? <tr><td colSpan={5}><EmptyState icon="search" title="No programs match" /></td></tr>
                  : pList.map((p) => (
                    <tr key={p.pid} className={`border-b border-line/60 last:border-0 ${p.status === "Suspicious" ? "bg-sev-critical/5" : "hover:bg-hover/50"}`}>
                      <td className="max-w-[240px] px-4 py-2.5 pl-5">
                        <span className="block truncate font-mono text-ink">{p.name}</span>
                        {p.reason && <span className="mt-0.5 block text-[11px] leading-snug text-sev-high" title={p.reason}>{p.reason}</span>}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-mute">{p.pid}</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-soft">{p.cpu}%</td>
                      <td className="px-4 py-2.5 font-mono text-xs text-soft">{p.memory_mb} MB</td>
                      <td className="px-4 py-2.5">{p.status === "Suspicious" ? <SeverityBadge level={p.risk_level} size="sm" /> : <span className="text-xs text-mute">Normal</span>}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Network connections" subtitle="Established connections to remote hosts" bodyClass="!px-0 !pb-0">
          <div className="max-h-[440px] overflow-auto">
            {conns && conns.available === false ? (
              <EmptyState icon="alert" title="Connection list unavailable" hint={`${conns.error || "Permission denied."} Try running the backend as administrator.`} />
            ) : (
              <table className="w-full text-left text-[13px]">
                <thead className="sticky top-0 bg-surface"><tr className="border-b border-line">
                  {["Remote address", "PID", "Protocol", "Status"].map((h) => <th key={h} className="label px-4 py-2.5 font-semibold first:pl-5">{h}</th>)}
                </tr></thead>
                <tbody>
                  {conns === null ? [0, 1, 2, 3].map((i) => <tr key={i}><td colSpan={4} className="px-5 py-1.5"><Skeleton className="h-8" /></td></tr>)
                    : cList.length === 0 ? <tr><td colSpan={4}><EmptyState icon="network" title="No active connections" hint="Established outbound connections will be listed here." /></td></tr>
                    : cList.map((c, i) => (
                      <tr key={`${c.remote_addr}-${c.pid}-${i}`} className={`border-b border-line/60 last:border-0 ${c.suspicious ? "bg-sev-critical/5" : "hover:bg-hover/50"}`}>
                        <td className="max-w-[260px] px-4 py-2.5 pl-5">
                          <span className="block truncate font-mono text-ink">{c.remote_addr}</span>
                          <span className="block truncate text-[11px] text-mute">{c.process || "unknown program"}</span>
                          {c.reason && <span className="mt-0.5 block text-[11px] leading-snug text-sev-high" title={c.reason}>{c.reason}</span>}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-mute">{c.pid ?? "–"}</td>
                        <td className="px-4 py-2.5 text-xs text-soft">{c.protocol}</td>
                        <td className="px-4 py-2.5">{c.suspicious ? <SeverityBadge level={c.risk_level} size="sm" /> : <span className="text-xs text-mute">Normal</span>}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      </div>

      <Card title="Try a demo detection" subtitle="Creates a clearly labelled [SIMULATED] incident so you can see alerts and the dashboard react. Development mode only.">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {DEMO.map((d) => (
            <button key={d.type} onClick={() => simulate(d.type)} disabled={!!simBusy}
                    className="group flex items-center gap-3 rounded-xl border border-line bg-canvas/40 p-3.5 text-left transition hover:border-brand/50 hover:bg-raised/50 disabled:opacity-60">
              <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-raised text-brand-soft transition group-hover:bg-brand/20">
                {simBusy === d.type ? <Spinner size={16} /> : <Icon name={d.icon} size={17} />}
              </span>
              <span>
                <span className="block text-[13px] font-medium text-ink">{d.label}</span>
                <span className="block text-[11px] text-mute">{d.hint}</span>
              </span>
            </button>
          ))}
        </div>
      </Card>
    </div>
  );
}
