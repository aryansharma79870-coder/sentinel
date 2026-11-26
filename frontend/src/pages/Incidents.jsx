import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { api } from "../lib/api.js";
import { SEVERITY, SEVERITY_ORDER, TYPES, caseNo, downloadBlob, timeAgo, truncate, typeLabel } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { Empty, Kbd, PageHead, SevTag, Skeleton, Spinner, StatusTag, TextTabs } from "../components/ui.jsx";
import { WantedPoster } from "../components/Western.jsx";
import { EASE } from "../components/Motion.jsx";

const PAGE_SIZE = 25;

function isTyping(el) {
  return el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable);
}

export default function Incidents({ route }) {
  const { params, go } = route;
  const { stats, version, drawer, openIncident, updateIncident, pushToast } = useApp();

  const status = params.status || "open";
  const riskLevel = params.risk_level || "";
  const type = params.incident_type || "";
  const search = params.search || "";

  const [searchInput, setSearchInput] = useState(search);
  const [page, setPage] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState(() => new Set());
  const [cursor, setCursor] = useState(-1);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [view, setView] = useState(() => { try { return localStorage.getItem("sentinel_board_view") || "board"; } catch { return "board"; } });
  const changeView = (v) => { setView(v); try { localStorage.setItem("sentinel_board_view", v); } catch { /* ignore */ } };

  const setFilter = useCallback((patch) => {
    go("incidents", { status, risk_level: riskLevel, incident_type: type, search, ...patch });
  }, [go, status, riskLevel, type, search]);

  useEffect(() => { setSearchInput(search); }, [search]);
  useEffect(() => {
    if (searchInput === search) return undefined;
    const t = setTimeout(() => setFilter({ search: searchInput.trim() }), 350);
    return () => clearTimeout(t);
  }, [searchInput, search, setFilter]);
  useEffect(() => { setPage(0); setSelected(new Set()); setCursor(-1); }, [status, riskLevel, type, search]);

  const query = useMemo(() => ({
    limit: PAGE_SIZE, offset: page * PAGE_SIZE,
    status: status === "all" ? "" : status, risk_level: riskLevel, incident_type: type, search,
  }), [page, status, riskLevel, type, search]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api.incidents(query)
      .then((d) => { if (!cancelled) { setData(d); setError(""); } })
      .catch((e) => { if (!cancelled) setError(e.message); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [query, version]);

  const items = data?.items || [];
  const ids = useMemo(() => items.map((i) => i.id), [items]);
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const allSelected = items.length > 0 && items.every((i) => selected.has(i.id));
  const hasFilters = riskLevel || type || search || status !== "open";

  function toggle(id) {
    setSelected((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  }

  useEffect(() => {
    const onKey = (e) => {
      if (drawer.id || isTyping(document.activeElement) || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "j" || e.key === "ArrowDown") { e.preventDefault(); setCursor((c) => Math.min(items.length - 1, c + 1)); }
      else if (e.key === "k" || e.key === "ArrowUp") { e.preventDefault(); setCursor((c) => Math.max(0, c - 1)); }
      else if (e.key === "Enter" && items[cursor]) openIncident(items[cursor].id, ids);
      else if (e.key === "x" && items[cursor]) toggle(items[cursor].id);
      else if (e.key === "/") { e.preventDefault(); document.getElementById("register-search")?.focus(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawer.id, items, ids, cursor, openIncident]);

  async function bulk(statusValue) {
    const targets = [...selected];
    setBulkBusy(true);
    const results = await Promise.allSettled(targets.map((id) => updateIncident(id, { status: statusValue })));
    const failed = results.filter((r) => r.status === "rejected").length;
    setBulkBusy(false);
    setSelected(new Set());
    pushToast({ message: failed ? `${targets.length - failed} filed, ${failed} failed.` : `${targets.length} case${targets.length > 1 ? "s" : ""} updated.` });
  }

  async function exportCsv() {
    setExporting(true);
    try {
      const blob = await api.exportCsv({ ...query, limit: undefined, offset: undefined });
      downloadBlob(blob, `sentinel-register-${new Date().toISOString().slice(0, 10)}.csv`);
    } catch (e) { pushToast({ message: e.message }); }
    finally { setExporting(false); }
  }

  const by = stats?.by_status || {};
  const tabs = [
    { value: "open", label: "Wanted", count: by.open },
    { value: "acknowledged", label: "Watching", count: by.acknowledged },
    { value: "resolved", label: "Captured", count: by.resolved },
    { value: "false_positive", label: "Pardoned", count: by.false_positive },
    { value: "all", label: "All", count: stats?.total },
  ];

  return (
    <div>
      <PageHead no="02" title="Wanted" kicker="Every threat the marshal finds gets a notice. Open one to see the evidence and what to do. Mark it captured once it is handled, or pardon it if it is harmless.">
        <div className="relative flex border border-ink" role="group" aria-label="View">
          {[["board", "Notices"], ["ledger", "List"]].map(([v, l]) => (
            <button key={v} onClick={() => changeView(v)} aria-pressed={view === v}
                    className={`relative px-3.5 py-1.5 font-mono text-[11.5px] uppercase tracking-wider transition-colors duration-300 ${view === v ? "text-paper" : "text-ink hover:bg-stripe"}`}>
              {view === v && <motion.span layoutId="view-pill" className="absolute inset-0 bg-ink" transition={{ type: "spring", stiffness: 420, damping: 36 }} />}
              <span className="relative">{l}</span>
            </button>
          ))}
        </div>
        <button className="btn-line" onClick={exportCsv} disabled={exporting}>{exporting ? <Spinner /> : "↓"} Export CSV</button>
      </PageHead>

      {/* Filters */}
      <div className="mb-5 grid gap-4 lg:grid-cols-[1fr_auto] lg:items-end">
        <TextTabs options={tabs} value={status} onChange={(v) => setFilter({ status: v })} />
        <div className="relative w-full lg:w-80">
          <input id="register-search" value={searchInput} onChange={(e) => setSearchInput(e.target.value)}
                 placeholder="Search by name or crime…  ( / )" className="field pr-8" aria-label="Search the register" />
          {searchInput && (
            <button onClick={() => { setSearchInput(""); setFilter({ search: "" }); }} className="absolute right-2 top-1/2 -translate-y-1/2 font-mono text-mute hover:text-ink" aria-label="Clear search">✕</button>
          )}
        </div>
      </div>
      <div className="mb-5 flex flex-wrap items-center gap-2 border-y border-rule py-2.5">
        <span className="label mr-2">Severity</span>
        {SEVERITY_ORDER.map((k) => {
          const on = riskLevel === k;
          return (
            <button key={k} onClick={() => setFilter({ risk_level: on ? "" : k })} aria-pressed={on}
                    className="border px-2.5 py-1 font-mono text-[11px] uppercase tracking-[0.12em] transition-colors"
                    style={on ? { background: SEVERITY[k].color, borderColor: SEVERITY[k].color, color: "rgb(var(--paper))" } : { borderColor: "rgb(var(--rule))", color: SEVERITY[k].color }}>
              {SEVERITY[k].label}
            </button>
          );
        })}
        <span className="mx-2 h-5 w-px bg-rule" />
        <span className="label mr-1">Kind</span>
        <select value={type} onChange={(e) => setFilter({ incident_type: e.target.value })} className="field !w-auto !py-1 !text-[12px]" aria-label="Filter by kind">
          <option value="">All kinds</option>
          {Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select>
        {hasFilters && <button className="btn-ghost !py-1" onClick={() => go("incidents", { status: "open" })}>Reset ✕</button>}
      </div>

      <AnimatePresence>
      {selected.size > 0 && (
        <motion.div initial={{ opacity: 0, y: -8, height: 0 }} animate={{ opacity: 1, y: 0, height: "auto" }} exit={{ opacity: 0, y: -8, height: 0 }}
                    transition={{ duration: 0.4, ease: EASE }}
                    className="mb-4 flex flex-wrap items-center gap-2 overflow-hidden bg-ink px-4 py-2.5 text-paper">
          <span className="num text-[13px]">{selected.size} selected</span>
          <span className="flex-1" />
          <button className="btn !border-paper/40 !text-paper hover:!bg-paper hover:!text-ink" disabled={bulkBusy} onClick={() => bulk("acknowledged")}>Watch</button>
          <button className="btn !border-paper !bg-paper !text-ink" disabled={bulkBusy} onClick={() => bulk("resolved")}>{bulkBusy ? <Spinner /> : "✓"} Captured</button>
          <button className="btn !border-paper/40 !text-paper hover:!bg-paper hover:!text-ink" disabled={bulkBusy} onClick={() => bulk("false_positive")}>Pardon</button>
          <button className="btn !border-transparent !text-paper/70" onClick={() => setSelected(new Set())}>Clear</button>
        </motion.div>
      )}
      </AnimatePresence>

      {error && <p className="mb-3 border-l-4 border-signal px-3 py-2 text-[13px] text-signal">{error}</p>}

      {view === "board" && (
        <div className="mb-4">
          {data === null ? (
            <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-80" />)}</div>
          ) : items.length === 0 ? (
            <div className="border border-dashed border-rule px-8 py-14 text-center">
              <p className="display text-[28px] text-ink">{hasFilters ? "No notice matches" : "No one is wanted"}</p>
              <p className="mt-1 text-[14.5px] text-ink2">{hasFilters ? "Loosen a filter or search for something else." : "Every case is dealt with. New notices appear here the moment the marshal finds something."}</p>
              {hasFilters && <button className="btn-line mt-5" onClick={() => go("incidents", { status: "all" })}>Show all</button>}
            </div>
          ) : (
            <motion.div layout className="grid gap-6 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              <AnimatePresence mode="popLayout">
                {items.map((i, idx) => (
                  <motion.div key={i.id} layout
                              initial={{ opacity: 0, y: 20, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, scale: 0.96 }}
                              transition={{ duration: 0.6, ease: EASE, delay: Math.min(idx, 12) * 0.04 }}
                              className={idx === cursor ? "outline outline-2 outline-offset-4 outline-ink" : ""}>
                    <WantedPoster incident={i} onOpen={() => { setCursor(idx); openIncident(i.id, ids); }} />
                  </motion.div>
                ))}
              </AnimatePresence>
            </motion.div>
          )}
        </div>
      )}

      {view === "ledger" && (
      <div className="overflow-x-auto border-t-2 border-ink">
        <table className="w-full min-w-[860px] text-left">
          <thead>
            <tr className="border-b border-ink">
              <th className="w-10 py-2.5 pl-1">
                <input type="checkbox" checked={allSelected} onChange={() => setSelected(allSelected ? new Set() : new Set(items.map((i) => i.id)))}
                       aria-label="Select all" className="h-3.5 w-3.5 accent-[rgb(var(--ink))]" />
              </th>
              {["Case", "Severity", "Subject & first finding", "Status", "Score", "Filed"].map((h) => (
                <th key={h} className="label px-3 py-2.5 !text-ink">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data === null ? (
              [0, 1, 2, 3, 4].map((i) => <tr key={i}><td colSpan={7} className="py-1.5"><Skeleton className="h-10" /></td></tr>)
            ) : items.length === 0 ? (
              <tr><td colSpan={7}>
                <Empty glyph={hasFilters ? "?" : "✓"} title={hasFilters ? "No cases match" : "No open cases"}
                       hint={hasFilters ? "Loosen a filter or search for something else." : "Everything has been dealt with. New detections are filed here automatically."}
                       action={hasFilters && <button className="btn-line" onClick={() => go("incidents", { status: "all" })}>Show everything</button>} />
              </td></tr>
            ) : items.map((i, idx) => {
              const s = SEVERITY[i.risk_level] || SEVERITY.low;
              const isCursor = idx === cursor;
              return (
                <tr key={i.id} onClick={() => { setCursor(idx); openIncident(i.id, ids); }}
                    className={`group cursor-pointer border-b border-rule transition-colors hover:bg-stripe/70 ${isCursor ? "bg-stripe" : ""} ${loading ? "opacity-60" : ""}`}
                    style={isCursor ? { boxShadow: "inset 3px 0 0 rgb(var(--ink))" } : undefined}>
                  <td className="py-3 pl-1" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" checked={selected.has(i.id)} onChange={() => toggle(i.id)} aria-label={`Select ${i.target}`}
                           className="h-3.5 w-3.5 accent-[rgb(var(--ink))]" />
                  </td>
                  <td className="num whitespace-nowrap px-3 py-3 text-[11.5px] text-mute">{caseNo(i.id)}</td>
                  <td className="px-3 py-3"><SevTag level={i.risk_level} size="sm" /></td>
                  <td className="max-w-[460px] px-3 py-3">
                    <p className="num truncate text-[14px] font-semibold text-ink group-hover:underline">{truncate(i.target, 64)}</p>
                    <p className="truncate text-[13px] text-ink2">
                      <span className="font-mono text-[10.5px] uppercase tracking-wider text-mute">{typeLabel(i)}</span>
                      {i.explanation?.evidence_points?.[0] ? ` — ${i.explanation.evidence_points[0]}` : ""}
                    </p>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3"><StatusTag status={i.status} /></td>
                  <td className="px-3 py-3">
                    <span className="num text-[15px] font-semibold" style={{ color: s.color }}>{Math.round(i.risk_score)}</span>
                  </td>
                  <td className="num whitespace-nowrap px-3 py-3 text-[11.5px] text-mute">
                    {timeAgo(i.created_at)}
                    {(i.evidence?.occurrences ?? 1) > 1 && <span className="ml-2 text-ink2">×{i.evidence.occurrences}</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      )}

      <div className="mt-3 flex flex-wrap items-center justify-between gap-3 font-mono text-[11.5px] text-mute">
        <span>
          {total === 0 ? "0 cases" : `Cases ${page * PAGE_SIZE + 1}–${Math.min(total, (page + 1) * PAGE_SIZE)} of ${total}`}
          <span className="ml-4 hidden md:inline"><Kbd>j</Kbd> <Kbd>k</Kbd> move · <Kbd>Enter</Kbd> open · <Kbd>x</Kbd> select · <Kbd>/</Kbd> search</span>
        </span>
        <span className="flex items-center gap-2">
          <button className="btn-line !px-2.5 !py-1" disabled={page === 0} onClick={() => setPage((p) => p - 1)} aria-label="Previous page">←</button>
          Page {page + 1} of {pages}
          <button className="btn-line !px-2.5 !py-1" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)} aria-label="Next page">→</button>
        </span>
      </div>
    </div>
  );
}
