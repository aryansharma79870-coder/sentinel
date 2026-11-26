import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../lib/api.js";
import { truncate } from "../lib/format.js";
import { Empty, PageHead, Panel, SevTag, Skeleton, Spinner } from "../components/ui.jsx";

/* Geometry of the schematic (SVG user units). */
const W = 1240;
const X = { listen: 20, listenW: 210, host: 300, hostW: 200, proc: 590, procW: 210, dest: 900, destW: 320 };
const TOP = 56;
const DEST_ROW = 30;
const ZONE_HEAD = 30;
const MAX_DEST = 34;
const MAX_LISTEN = 16;

const ZONES = [
  { key: "internet", label: "Internet" },
  { key: "local", label: "Local network" },
  { key: "loopback", label: "This computer (loopback)" },
];

const C = {
  ink: "rgb(var(--ink))", ink2: "rgb(var(--ink2))", mute: "rgb(var(--mute))", rule: "rgb(var(--rule))",
  paper: "rgb(var(--paper))", sheet: "rgb(var(--sheet))", stripe: "rgb(var(--stripe))",
  signal: "rgb(var(--signal))", high: "rgb(var(--high))", safe: "rgb(var(--safe))", pen: "rgb(var(--pen))",
};

const riskColor = (score) => (score >= 55 ? C.signal : score >= 25 ? C.high : C.ink);

function curve(x1, y1, x2, y2) {
  const dx = (x2 - x1) * 0.5;
  return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
}

function buildModel(topo, { showLoopback, flaggedOnly }) {
  const conns = (topo?.connections || []).filter((c) =>
    (showLoopback || c.zone !== "loopback") && (!flaggedOnly || c.risk_score >= 25));

  // Destinations: one node per remote address (ports aggregated).
  const destMap = new Map();
  for (const c of conns) {
    const key = `${c.zone}|${c.remote_ip}`;
    const d = destMap.get(key) || { key, ip: c.remote_ip, zone: c.zone, ports: new Map(), score: 0, count: 0, procs: new Set() };
    d.ports.set(c.remote_port, c.service);
    d.score = Math.max(d.score, c.risk_score);
    d.count += 1;
    d.procs.add(c.process);
    destMap.set(key, d);
  }
  const zoneRank = { internet: 0, local: 1, loopback: 2 };
  let dests = [...destMap.values()].sort((a, b) => b.score - a.score || zoneRank[a.zone] - zoneRank[b.zone] || b.count - a.count);
  const hiddenDest = Math.max(0, dests.length - MAX_DEST);
  dests = dests.slice(0, MAX_DEST);
  const shownDestKeys = new Set(dests.map((d) => d.key));

  // Programs: one node per process name that talks to a shown destination.
  const procMap = new Map();
  const edgeMap = new Map();
  for (const c of conns) {
    const dkey = `${c.zone}|${c.remote_ip}`;
    if (!shownDestKeys.has(dkey)) continue;
    const p = procMap.get(c.process) || { key: c.process, name: c.process, count: 0, score: 0, pids: new Set() };
    p.count += 1;
    p.score = Math.max(p.score, c.risk_score);
    if (c.pid) p.pids.add(c.pid);
    procMap.set(c.process, p);
    const ekey = `${c.process}->${dkey}`;
    const e = edgeMap.get(ekey) || { key: ekey, proc: c.process, dest: dkey, ports: new Set(), count: 0, score: 0, reasons: new Set() };
    e.ports.add(c.remote_port);
    e.count += 1;
    e.score = Math.max(e.score, c.risk_score);
    if (c.reason) e.reasons.add(c.reason);
    edgeMap.set(ekey, e);
  }
  const procs = [...procMap.values()].sort((a, b) => b.score - a.score || b.count - a.count || a.name.localeCompare(b.name));

  // Listening ports (left): exposed first.
  const allListen = topo?.listening || [];
  const listen = allListen.slice(0, MAX_LISTEN);

  // Vertical layout.
  let y = TOP;
  const destPos = new Map();
  const bands = [];
  for (const z of ZONES) {
    const items = dests.filter((d) => d.zone === z.key);
    if (!items.length) continue;
    const start = y;
    y += ZONE_HEAD;
    for (const d of items) { destPos.set(d.key, y + DEST_ROW / 2); y += DEST_ROW; }
    bands.push({ ...z, y: start, h: y - start, count: items.length });
    y += 12;
  }
  const hostH = 108 + (topo?.host?.interfaces?.length || 0) * 17;
  const H = Math.max(y + 30, TOP + procs.length * 34 + 40, TOP + listen.length * 30 + 60, TOP + hostH + 60, 420);
  const mid = TOP + (H - TOP - 30) / 2;

  const procGap = Math.min(46, Math.max(30, (H - TOP - 60) / Math.max(1, procs.length)));
  const procTop = mid - (procs.length * procGap) / 2 + procGap / 2;
  const procPos = new Map(procs.map((p, i) => [p.key, procTop + i * procGap]));

  const listenGap = 30;
  const listenTop = mid - (listen.length * listenGap) / 2 + listenGap / 2;
  const listenPos = listen.map((_, i) => listenTop + i * listenGap);

  return {
    dests, procs, edges: [...edgeMap.values()], listen, listenPos, destPos, procPos, bands, H, mid, hostH,
    hiddenDest, hiddenListen: Math.max(0, allListen.length - listen.length), total: conns.length,
  };
}

function Diagram({ topo, model, focus, setFocus, selected, setSelected }) {
  const { dests, procs, edges, listen, listenPos, destPos, procPos, bands, H, mid, hostH } = model;
  const hostTop = mid - hostH / 2;
  const host = topo.host || {};

  // Which nodes/edges relate to the focused node?
  const related = useMemo(() => {
    if (!focus) return null;
    const set = new Set([focus]);
    for (const e of edges) {
      if (`p:${e.proc}` === focus || `d:${e.dest}` === focus || `e:${e.key}` === focus) {
        set.add(`p:${e.proc}`); set.add(`d:${e.dest}`); set.add(`e:${e.key}`); set.add("host");
      }
    }
    if (focus === "host") { procs.forEach((p) => set.add(`p:${p.key}`)); listen.forEach((l) => set.add(`l:${l.port}:${l.process}`)); }
    if (focus.startsWith("l:")) set.add("host");
    return set;
  }, [focus, edges, procs, listen]);

  const dim = (key) => (related && !related.has(key) ? 0.12 : 1);
  const font = { mono: '"IBM Plex Mono", Consolas, monospace', sans: '"IBM Plex Sans Condensed", sans-serif', serif: '"Fraunces Variable", Georgia, serif' };

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="block w-full min-w-[1040px]" role="img" aria-label="Network map of this computer"
         onMouseLeave={() => setFocus(null)}>
      <defs>
        <pattern id="nm-grid" width="20" height="20" patternUnits="userSpaceOnUse">
          <path d="M20 0H0V20" fill="none" style={{ stroke: C.rule }} strokeWidth="0.4" opacity="0.6" />
        </pattern>
        <marker id="nm-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" style={{ fill: C.ink }} />
        </marker>
      </defs>
      <rect x="0" y="0" width={W} height={H} fill="url(#nm-grid)" />

      {/* Column headings */}
      {[
        [X.listen, "Open ports", "who may connect in"],
        [X.host, "This computer", "interfaces"],
        [X.proc, "Programs", "with live connections"],
        [X.dest, "Destinations", "by network zone · port"],
      ].map(([x, t, s]) => (
        <g key={t}>
          <text x={x} y={22} style={{ fill: C.ink, fontFamily: font.mono, fontSize: 11, letterSpacing: "0.16em", fontWeight: 600 }}>{t.toUpperCase()}</text>
          <text x={x} y={38} style={{ fill: C.mute, fontFamily: font.sans, fontSize: 12 }}>{s}</text>
        </g>
      ))}

      {/* Zone bands */}
      {bands.map((b) => (
        <g key={b.key}>
          <rect x={X.dest - 14} y={b.y} width={X.destW + 28} height={b.h} style={{ fill: b.key === "internet" ? C.stripe : "transparent", stroke: C.rule }} strokeDasharray={b.key === "internet" ? "" : "4 3"} />
          <text x={X.dest - 6} y={b.y + 19} style={{ fill: C.ink2, fontFamily: font.mono, fontSize: 10.5, letterSpacing: "0.14em", fontWeight: 600 }}>
            {b.label.toUpperCase()} · {b.count}
          </text>
        </g>
      ))}

      {/* Edges: listening ports -> host */}
      {listen.map((l, i) => {
        const key = `l:${l.port}:${l.process}`;
        const exposed = l.exposure === "all networks";
        const y = listenPos[i];
        const hy = Math.max(hostTop + 20, Math.min(hostTop + hostH - 12, y));
        return (
          <path key={key} d={curve(X.listen + X.listenW, y, X.host, hy)} fill="none"
                style={{ stroke: l.note ? C.signal : exposed ? C.ink : C.mute, opacity: dim(key) }}
                strokeWidth={exposed ? 1.4 : 1} strokeDasharray={exposed ? "" : "3 3"} />
        );
      })}

      {/* Edges: host -> programs */}
      {procs.map((p) => {
        const y = procPos.get(p.key);
        const hy = Math.max(hostTop + 30, Math.min(hostTop + hostH - 12, y));
        return (
          <path key={`hp:${p.key}`} d={curve(X.host + X.hostW, hy, X.proc, y)} fill="none"
                style={{ stroke: p.score >= 25 ? riskColor(p.score) : C.ink2, opacity: dim(`p:${p.key}`) * 0.75 }} strokeWidth={1.2} />
        );
      })}

      {/* Edges: programs -> destinations */}
      {edges.map((e) => {
        const y1 = procPos.get(e.proc);
        const y2 = destPos.get(e.dest);
        if (y1 === undefined || y2 === undefined) return null;
        const flagged = e.score >= 25;
        const loop = e.dest.startsWith("loopback");
        const key = `e:${e.key}`;
        return (
          <g key={key} style={{ opacity: dim(key) }} onMouseEnter={() => setFocus(key)} onClick={() => setSelected({ kind: "edge", key: e.key })} className="cursor-pointer">
            <path d={curve(X.proc + X.procW, y1, X.dest, y2)} fill="none" style={{ stroke: "transparent" }} strokeWidth={10} />
            <path d={curve(X.proc + X.procW, y1, X.dest, y2)} fill="none" markerEnd="url(#nm-arrow)"
                  style={{ stroke: flagged ? riskColor(e.score) : loop ? C.mute : C.ink, opacity: flagged ? 1 : 0.55 }}
                  strokeWidth={Math.min(4, 1 + Math.log2(e.count))} strokeDasharray={flagged ? "6 4" : loop ? "2 3" : ""}
                  className={flagged ? "animate-dash" : ""} />
          </g>
        );
      })}

      {/* Listening port tags */}
      {listen.map((l, i) => {
        const key = `l:${l.port}:${l.process}`;
        const exposed = l.exposure === "all networks";
        const y = listenPos[i];
        return (
          <g key={key} transform={`translate(${X.listen},${y - 11})`} style={{ opacity: dim(key) }}
             onMouseEnter={() => setFocus(key)} onClick={() => setSelected({ kind: "listen", key, item: l })} className="cursor-pointer">
            <rect width={X.listenW} height={22} style={{ fill: C.sheet, stroke: l.note ? C.signal : exposed ? C.ink : C.rule }} strokeWidth={l.note ? 1.6 : 1} />
            <rect width={6} height={22} style={{ fill: l.note ? C.signal : exposed ? C.ink : "transparent" }} />
            <text x={13} y={15} style={{ fill: C.ink, fontFamily: font.mono, fontSize: 11.5, fontWeight: 600 }}>:{l.port}</text>
            <text x={62} y={15} style={{ fill: C.ink2, fontFamily: font.sans, fontSize: 11.5 }}>{truncate(l.service || l.process || "unknown", 20)}</text>
          </g>
        );
      })}
      {model.hiddenListen > 0 && (
        <text x={X.listen} y={listenPos[listen.length - 1] + 30} style={{ fill: C.mute, fontFamily: font.mono, fontSize: 10.5 }}>
          + {model.hiddenListen} more ports (see table below)
        </text>
      )}

      {/* Host block */}
      <g transform={`translate(${X.host},${hostTop})`} style={{ opacity: dim("host") }} onMouseEnter={() => setFocus("host")} className="cursor-default">
        <rect width={X.hostW} height={hostH} style={{ fill: C.sheet, stroke: C.ink }} strokeWidth={2} />
        <rect width={X.hostW} height={22} style={{ fill: C.ink }} />
        <text x={10} y={15} style={{ fill: C.paper, fontFamily: font.mono, fontSize: 10.5, letterSpacing: "0.16em", fontWeight: 600 }}>THIS COMPUTER</text>
        <text x={10} y={50} style={{ fill: C.ink, fontFamily: font.serif, fontSize: 19, fontWeight: 600 }}>{truncate(host.hostname || "localhost", 17)}</text>
        <text x={10} y={70} style={{ fill: C.mute, fontFamily: font.mono, fontSize: 10, letterSpacing: "0.12em" }}>INTERFACES</text>
        {(host.interfaces || []).map((it, i) => (
          <g key={`${it.name}-${it.ip}`} transform={`translate(10,${86 + i * 17})`}>
            <rect y={-8} width={6} height={6} style={{ fill: it.zone === "loopback" ? "transparent" : C.ink, stroke: C.ink }} />
            <text x={12} y={-1} style={{ fill: C.ink, fontFamily: font.mono, fontSize: 10.5 }}>{truncate(it.ip, 22)}</text>
            <title>{it.name}</title>
          </g>
        ))}
        <text x={10} y={hostH - 10} style={{ fill: C.mute, fontFamily: font.mono, fontSize: 10 }}>
          {model.total} conn · {topo.counts?.listening ?? 0} ports
        </text>
      </g>

      {/* Program nodes */}
      {procs.map((p) => {
        const y = procPos.get(p.key);
        const key = `p:${p.key}`;
        const flagged = p.score >= 25;
        return (
          <g key={key} transform={`translate(${X.proc},${y - 13})`} style={{ opacity: dim(key) }}
             onMouseEnter={() => setFocus(key)} onClick={() => setSelected({ kind: "proc", key: p.key })} className="cursor-pointer">
            <rect width={X.procW} height={26} style={{ fill: flagged ? C.paper : C.sheet, stroke: flagged ? riskColor(p.score) : C.ink }} strokeWidth={flagged ? 2 : 1} />
            {flagged && <rect width={6} height={26} style={{ fill: riskColor(p.score) }} />}
            <text x={flagged ? 13 : 9} y={17} style={{ fill: C.ink, fontFamily: font.mono, fontSize: 11.5, fontWeight: 600 }}>{truncate(p.name, 22)}</text>
            <text x={X.procW - 8} y={17} textAnchor="end" style={{ fill: C.mute, fontFamily: font.mono, fontSize: 10.5 }}>×{p.count}</text>
          </g>
        );
      })}

      {/* Destination nodes */}
      {dests.map((d) => {
        const y = destPos.get(d.key);
        const key = `d:${d.key}`;
        const flagged = d.score >= 25;
        const ports = [...d.ports.entries()].slice(0, 3).map(([port, svc]) => `:${port}${svc ? ` ${svc}` : ""}`).join("  ");
        return (
          <g key={key} transform={`translate(${X.dest},${y - 12})`} style={{ opacity: dim(key) }}
             onMouseEnter={() => setFocus(key)} onClick={() => setSelected({ kind: "dest", key: d.key })} className="cursor-pointer">
            <rect width={X.destW} height={24} style={{ fill: C.sheet, stroke: flagged ? riskColor(d.score) : C.ink }} strokeWidth={flagged ? 2 : 1} />
            {flagged && <rect width={6} height={24} style={{ fill: riskColor(d.score) }} />}
            <text x={flagged ? 13 : 9} y={16} style={{ fill: C.ink, fontFamily: font.mono, fontSize: 11.5, fontWeight: 600 }}>{truncate(d.ip, 26)}</text>
            <text x={X.destW - 8} y={16} textAnchor="end" style={{ fill: flagged ? riskColor(d.score) : C.ink2, fontFamily: font.mono, fontSize: 10.5 }}>{truncate(ports, 26)}</text>
          </g>
        );
      })}
      {model.hiddenDest > 0 && (
        <text x={X.dest} y={H - 14} style={{ fill: C.mute, fontFamily: font.mono, fontSize: 10.5 }}>
          + {model.hiddenDest} more destinations (see table below)
        </text>
      )}
      {!dests.length && (
        <text x={X.dest} y={TOP + 30} style={{ fill: C.mute, fontFamily: font.sans, fontSize: 14 }}>No connections match the current view.</text>
      )}
    </svg>
  );
}

function SelectionDetail({ topo, model, selected, onClose }) {
  if (!selected) return null;
  const conns = topo.connections || [];
  let title = "";
  let rows = [];
  if (selected.kind === "proc") {
    title = `Program · ${selected.key}`;
    rows = conns.filter((c) => c.process === selected.key);
  } else if (selected.kind === "dest") {
    const [zone, ip] = selected.key.split("|");
    title = `Destination · ${ip} (${zone})`;
    rows = conns.filter((c) => c.remote_ip === ip && c.zone === zone);
  } else if (selected.kind === "edge") {
    const e = model.edges.find((x) => x.key === selected.key);
    if (e) {
      const [zone, ip] = e.dest.split("|");
      title = `${e.proc} → ${ip}`;
      rows = conns.filter((c) => c.process === e.proc && c.remote_ip === ip && c.zone === zone);
    }
  } else if (selected.kind === "listen") {
    const l = selected.item;
    return (
      <Panel title={`Open port · :${l.port}`} action={<button className="label hover:!text-ink" onClick={onClose}>Close ✕</button>}>
        <p className="text-[15px] text-ink">
          <b>{l.process || "An unknown program"}</b> accepts connections on port <b className="num">{l.port}</b>
          {l.service ? ` (${l.service})` : ""}, reachable from <b>{l.exposure}</b>.
        </p>
        {l.note && <p className="mt-2 border-l-4 border-signal pl-3 text-[14px] text-signal">{l.note}. Close it or restrict it with the Windows firewall unless you need it.</p>}
        <p className="num mt-2 text-[12px] text-mute">Bound to {l.addresses.join(", ")}</p>
      </Panel>
    );
  }
  return (
    <Panel title={title} note={`${rows.length} connection(s)`} action={<button className="label hover:!text-ink" onClick={onClose}>Close ✕</button>} bodyClass="">
      <ConnTable rows={rows} />
    </Panel>
  );
}

function ConnTable({ rows }) {
  if (!rows.length) return <Empty title="No connections" />;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[680px] text-left">
        <thead><tr className="border-b border-ink">
          {["Program", "Remote address", "Port", "Zone", "Verdict"].map((h) => <th key={h} className="label px-4 py-2 !text-ink">{h}</th>)}
        </tr></thead>
        <tbody>
          {rows.map((c, i) => (
            <tr key={`${c.remote_ip}-${c.remote_port}-${c.local_port}-${i}`} className={`border-b border-rule align-top ${c.risk_score >= 25 ? "bg-signal/5" : ""}`}>
              <td className="num px-4 py-2 text-[12.5px] text-ink">{c.process}<span className="text-mute"> · {c.pid}</span></td>
              <td className="num px-4 py-2 text-[12.5px] text-ink">{c.remote_ip}</td>
              <td className="num px-4 py-2 text-[12.5px] text-ink2">{c.remote_port}{c.service ? ` · ${c.service}` : ""}</td>
              <td className="px-4 py-2 font-mono text-[11px] uppercase tracking-wider text-ink2">{c.zone}</td>
              <td className="px-4 py-2">
                {c.risk_score >= 25 ? <><SevTag level={c.risk_level} size="sm" /><p className="mt-1 text-[12px] leading-snug text-signal">{c.reason}</p></>
                  : <span className="font-mono text-[11px] uppercase tracking-wider text-mute">normal</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function NetworkMap() {
  const [topo, setTopo] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [auto, setAuto] = useState(true);
  const [showLoopback, setShowLoopback] = useState(false);
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [focus, setFocus] = useState(null);
  const [selected, setSelected] = useState(null);
  const [updated, setUpdated] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    try { setTopo(await api.topology()); setError(""); setUpdated(new Date()); }
    catch (e) { setError(e.message); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!auto) return undefined;
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [auto, load]);

  const model = useMemo(() => (topo ? buildModel(topo, { showLoopback, flaggedOnly }) : null), [topo, showLoopback, flaggedOnly]);
  const counts = topo?.counts || {};

  return (
    <div>
      <PageHead no="06" title="Network" kicker="Your computer sits in the middle. Open ports are its doors, programs are the ones talking, and every line is a real live connection to another address, labelled by its port. Drawn live, nothing made up.">
        <button className="btn-line" onClick={load} disabled={loading}>{loading ? <Spinner /> : "↻"} Redraw</button>
      </PageHead>

      <div className="mb-6 grid grid-cols-2 border-y-2 border-ink md:grid-cols-5">
        {[
          ["Computer", topo?.host?.hostname || "…"],
          ["Live connections", counts.connections],
          ["To the internet", counts.internet],
          ["Open ports · exposed", counts.listening !== undefined ? `${counts.listening} · ${counts.exposed}` : null],
          ["Flagged", counts.flagged, counts.flagged ? "text-signal" : "text-safe"],
        ].map(([k, v, cls], i) => (
          <div key={k} className={`min-w-0 px-4 py-4 ${i ? "border-l border-rule" : ""}`}>
            <p className="label">{k}</p>
            <p className={`num mt-1 truncate text-[24px] font-semibold leading-none ${cls || "text-ink"}`}>{v ?? "…"}</p>
          </div>
        ))}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-x-6 gap-y-2 text-[14px] text-ink2">
        <label className="flex cursor-pointer items-center gap-2"><input type="checkbox" checked={showLoopback} onChange={(e) => setShowLoopback(e.target.checked)} className="accent-[rgb(var(--ink))]" /> Show loopback (this computer to itself)</label>
        <label className="flex cursor-pointer items-center gap-2"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} className="accent-[rgb(var(--ink))]" /> Only flagged</label>
        <label className="flex cursor-pointer items-center gap-2"><input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} className="accent-[rgb(var(--ink))]" /> Redraw every 10 s</label>
        <span className="num ml-auto text-[12px] text-mute">{updated ? `drawn ${updated.toLocaleTimeString()}` : ""}</span>
      </div>

      {error && <p className="mb-3 border-l-4 border-signal px-3 py-2 text-[13px] text-signal">{error}</p>}

      <section className="marks overflow-x-auto border border-ink bg-sheet p-3">
        {!topo ? <Skeleton className="h-[480px]" /> : topo.available === false ? (
          <Empty glyph="!" title="Connections are unavailable" hint={`${topo.error || "Permission denied."} Try running the backend as administrator.`} />
        ) : (
          <Diagram topo={topo} model={model} focus={focus} setFocus={setFocus} selected={selected} setSelected={setSelected} />
        )}
      </section>

      {/* Legend */}
      <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-2 font-mono text-[11px] uppercase tracking-wider text-ink2">
        <span className="flex items-center gap-2"><svg width="34" height="8"><line x1="0" y1="4" x2="34" y2="4" style={{ stroke: C.ink }} strokeWidth="1.5" opacity=".6" /></svg> normal connection</span>
        <span className="flex items-center gap-2"><svg width="34" height="8"><line x1="0" y1="4" x2="34" y2="4" style={{ stroke: C.signal }} strokeWidth="2" strokeDasharray="6 4" /></svg> flagged (moving)</span>
        <span className="flex items-center gap-2"><svg width="34" height="8"><line x1="0" y1="4" x2="34" y2="4" style={{ stroke: C.mute }} strokeDasharray="3 3" /></svg> local-only port</span>
        <span className="flex items-center gap-2"><span className="inline-block h-3 w-3 bg-ink" /> reachable from the network</span>
        <span className="flex items-center gap-2"><span className="inline-block h-3 w-3 bg-signal" /> risky service exposed</span>
        <span className="normal-case tracking-normal text-mute">Hover to trace a path · click a node for details · line weight = number of connections</span>
      </div>

      {selected && topo && model && (
        <div className="mt-6 animate-rise">
          <SelectionDetail topo={topo} model={model} selected={selected} onClose={() => setSelected(null)} />
        </div>
      )}

      {topo && (
        <div className="mt-10 grid gap-6 xl:grid-cols-2">
          <Panel title="Open ports on this computer" note="Programs accepting connections, and who can reach them" bodyClass="">
            <div className="max-h-[420px] overflow-auto">
              <table className="w-full text-left">
                <thead className="sticky top-0 bg-sheet"><tr className="border-b border-ink">
                  {["Port", "Service", "Program", "Reachable from"].map((h) => <th key={h} className="label px-4 py-2 !text-ink">{h}</th>)}
                </tr></thead>
                <tbody>
                  {(topo.listening || []).map((l) => (
                    <tr key={`${l.port}-${l.process}`} className={`border-b border-rule align-top ${l.note ? "bg-signal/5" : ""}`}>
                      <td className="num px-4 py-2 text-[12.5px] font-semibold text-ink">{l.port}</td>
                      <td className="px-4 py-2 text-[13px] text-ink2">{l.service || "—"}</td>
                      <td className="num px-4 py-2 text-[12px] text-ink">{l.process || "unknown"}</td>
                      <td className="px-4 py-2 text-[13px]">
                        <span className={l.exposure === "all networks" ? "font-semibold text-ink" : "text-mute"}>{l.exposure}</span>
                        {l.note && <p className="text-[12px] leading-snug text-signal">{l.note}</p>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
          <Panel title="Every live connection" note="Worst first" bodyClass="">
            <div className="max-h-[420px] overflow-auto">
              <ConnTable rows={(topo.connections || []).filter((c) => showLoopback || c.zone !== "loopback")} />
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
