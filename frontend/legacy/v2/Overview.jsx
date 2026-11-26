import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../lib/api.js";
import { SEVERITY, TYPES, greeting, timeAgo, truncate, typeLabel } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { ActivityChart, BarList, SeverityDonut } from "../components/charts.jsx";
import { Icon } from "../components/Icons.jsx";
import { Card, EmptyState, RiskRing, SeverityBadge, Skeleton, Spinner } from "../components/ui.jsx";

function Hero({ stats, go, email }) {
  if (!stats) return <Skeleton className="h-36" />;
  const crit = stats.active_by_level.critical;
  const high = stats.active_by_level.high;
  const needs = stats.needs_attention;
  const tone = crit > 0 ? "critical" : high > 0 ? "high" : "low";
  const sev = SEVERITY[tone];
  const name = (email || "").split("@")[0];

  const headline = crit > 0 ? "Threat detected" : high > 0 ? "Attention needed" : "You're protected";
  const body = needs > 0
    ? `${needs} unresolved high-risk ${needs === 1 ? "threat needs" : "threats need"} a decision${crit ? `, including ${crit} critical` : ""}. Open one to see exactly what happened and what to do.`
    : "No unresolved high-risk threats. Sentinel keeps watching your downloads, links, running programs and network connections.";

  return (
    <div className="relative overflow-hidden rounded-2xl border p-6 shadow-card md:p-7" style={{ borderColor: `${sev.color}40`, background: `linear-gradient(135deg, ${sev.color}14, #0d0f15 60%)` }}>
      <div className="pointer-events-none absolute -right-16 -top-16 h-56 w-56 rounded-full blur-3xl" style={{ background: `${sev.color}22` }} />
      <div className="relative flex flex-wrap items-center gap-6">
        <div className="relative flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl" style={{ background: `${sev.color}1f`, color: sev.color }}>
          {needs > 0 && <span className="absolute inset-0 animate-pulseRing rounded-2xl" style={{ background: `${sev.color}33` }} />}
          <Icon name={needs > 0 ? "alert" : "shieldCheck"} size={30} />
        </div>
        <div className="min-w-[240px] flex-1">
          <p className="text-xs font-medium text-mute">{greeting(name)}</p>
          <h2 className="mt-0.5 text-[26px] font-semibold tracking-tight" style={{ color: needs > 0 ? sev.color : "#eef0f6" }}>{headline}</h2>
          <p className="mt-1.5 max-w-xl text-[13px] leading-relaxed text-soft">{body}</p>
        </div>
        <div className="flex gap-2.5">
          {needs > 0 ? (
            <button className="btn-primary h-10 px-4" onClick={() => go("incidents", { status: "open" })}>
              Review {needs} {needs === 1 ? "threat" : "threats"} <Icon name="arrowR" size={15} />
            </button>
          ) : (
            <button className="btn-primary h-10 px-4" onClick={() => go("scanner")}>
              <Icon name="scan" size={15} /> Scan something
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function Kpi({ label, value, hint, icon, tone = "#6d6af8", onClick }) {
  return (
    <button onClick={onClick} className="card group flex items-start justify-between p-4 text-left transition hover:border-line-strong hover:bg-raised/40">
      <div>
        <p className="label">{label}</p>
        <p className="mt-2 text-[28px] font-semibold leading-none tracking-tight text-ink">{value ?? "–"}</p>
        <p className="mt-2 text-xs text-mute">{hint}</p>
      </div>
      <span className="flex h-9 w-9 items-center justify-center rounded-lg transition group-hover:scale-105" style={{ background: `${tone}1a`, color: tone }}>
        <Icon name={icon} size={17} />
      </span>
    </button>
  );
}

function TriageQueue({ go }) {
  const { version, openIncident, updateIncident } = useApp();
  const [items, setItems] = useState(null);
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState(null);

  useEffect(() => {
    let cancelled = false;
    api.incidents({ status: "open", limit: 100 })
      .then((d) => {
        if (cancelled) return;
        const serious = d.items
          .filter((i) => i.risk_level === "critical" || i.risk_level === "high")
          .sort((a, b) => SEVERITY[b.risk_level].rank - SEVERITY[a.risk_level].rank || new Date(b.created_at) - new Date(a.created_at));
        setItems(serious);
        setError("");
      })
      .catch((e) => !cancelled && setError(e.message));
    return () => { cancelled = true; };
  }, [version]);

  const quick = useCallback(async (e, id, status) => {
    e.stopPropagation();
    setBusyId(id);
    try { await updateIncident(id, { status }); setItems((l) => l && l.filter((i) => i.id !== id)); }
    catch (err) { setError(err.message); }
    finally { setBusyId(null); }
  }, [updateIncident]);

  const ids = useMemo(() => (items || []).map((i) => i.id), [items]);

  return (
    <Card
      title="Needs your attention"
      subtitle="Open high-risk threats, most severe first"
      action={<button className="btn-quiet !py-1 text-xs" onClick={() => go("incidents", { status: "open" })}>View all <Icon name="chevR" size={14} /></button>}
      bodyClass="!px-0 !pb-2"
    >
      {error && <p className="px-5 pb-2 text-xs text-sev-critical">{error}</p>}
      {items === null ? (
        <div className="space-y-2 px-5 pb-3"><Skeleton className="h-14" /><Skeleton className="h-14" /><Skeleton className="h-14" /></div>
      ) : items.length === 0 ? (
        <EmptyState title="All clear" hint="There are no open high-risk threats. New detections will appear here instantly." />
      ) : (
        <ul className="divide-y divide-line">
          {items.slice(0, 6).map((i) => {
            const sev = SEVERITY[i.risk_level];
            const meta = TYPES[i.incident_type];
            return (
              <li key={i.id}>
                <div role="button" tabIndex={0} onClick={() => openIncident(i.id, ids)}
                     onKeyDown={(e) => e.key === "Enter" && openIncident(i.id, ids)}
                     className="group flex cursor-pointer items-center gap-3.5 px-5 py-3 transition hover:bg-hover/60">
                  <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg" style={{ background: `${sev.color}1a`, color: sev.color }}>
                    <Icon name={meta?.icon || "alert"} size={17} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-mono text-[13px] font-medium text-ink">{truncate(i.target, 52)}</p>
                    <p className="mt-0.5 truncate text-xs text-mute">{i.explanation?.what_happened || typeLabel(i)}</p>
                  </div>
                  <div className="hidden shrink-0 text-right sm:block">
                    <SeverityBadge level={i.risk_level} size="sm" />
                    <p className="mt-1 text-[11px] text-mute">{timeAgo(i.created_at)}</p>
                  </div>
                  <div className="flex shrink-0 gap-1 opacity-60 transition group-hover:opacity-100">
                    {busyId === i.id ? <Spinner size={16} /> : (
                      <>
                        <button className="btn-ghost !p-1.5" title="Mark resolved" aria-label="Mark resolved" onClick={(e) => quick(e, i.id, "resolved")}><Icon name="check" size={15} /></button>
                        <button className="btn-ghost !p-1.5" title="Not a threat" aria-label="Not a threat" onClick={(e) => quick(e, i.id, "false_positive")}><Icon name="x" size={15} /></button>
                      </>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

function QuickScan() {
  const { openIncident } = useApp();
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [exp, setExp] = useState(null);
  const [error, setError] = useState("");

  async function submit(e) {
    e.preventDefault();
    if (!url.trim() || busy) return;
    setBusy(true); setError(""); setResult(null); setExp(null);
    try {
      const r = await api.scanUrl(url.trim());
      setResult(r);
      try { setExp((await api.incident(r.incident_id)).explanation); } catch { /* summary still shows */ }
    } catch (err) { setError(err.message); }
    finally { setBusy(false); }
  }

  return (
    <Card title="Check a link" subtitle="Paste any link to see if it's safe before you click it">
      <form onSubmit={submit} className="flex gap-2">
        <div className="relative flex-1">
          <Icon name="link" size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-faint" />
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/login" className="field h-10 pl-9 pr-3 text-[13px]" aria-label="URL to check" />
        </div>
        <button className="btn-primary h-10" disabled={!url.trim() || busy}>{busy ? <Spinner size={15} /> : <Icon name="scan" size={15} />} Check</button>
      </form>
      {error && <p className="mt-3 text-xs text-sev-critical">{error}</p>}
      {result && (
        <div className="mt-4 flex animate-fadeIn items-center gap-4 rounded-xl border border-line bg-canvas/50 p-4">
          <RiskRing score={result.risk_score} level={result.risk_level} size={64} stroke={6} />
          <div className="min-w-0 flex-1">
            <SeverityBadge level={result.risk_level} />
            <p className="mt-1.5 text-[13px] leading-snug text-ink">
              {result.risk_level === "low" ? "No warning signs found for this link." : exp?.evidence_points?.[0] || result.reasoning}
            </p>
          </div>
          <button className="btn-ghost shrink-0" onClick={() => openIncident(result.incident_id)}>Details</button>
        </div>
      )}
    </Card>
  );
}

export default function Overview({ route }) {
  const { stats, statsError, version, openIncident, email } = useApp();
  const { go } = route;
  const [recent, setRecent] = useState(null);

  useEffect(() => {
    let cancelled = false;
    api.incidents({ limit: 8 }).then((d) => !cancelled && setRecent(d.items)).catch(() => !cancelled && setRecent([]));
    return () => { cancelled = true; };
  }, [version]);

  const today = stats?.timeline?.[stats.timeline.length - 1];
  const todayCount = today ? today.critical + today.high + today.moderate + today.low : null;
  const typeRows = useMemo(
    () => Object.entries(stats?.by_type || {}).map(([k, v]) => ({ key: k, label: TYPES[k]?.label || k, value: v })).sort((a, b) => b.value - a.value),
    [stats],
  );
  const recentIds = useMemo(() => (recent || []).map((i) => i.id), [recent]);

  if (!stats && statsError) {
    return <EmptyState icon="alert" title="Couldn't load your dashboard" hint={statsError} />;
  }

  return (
    <div className="space-y-5">
      <Hero stats={stats} go={go} email={email} />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Needs attention" value={stats?.needs_attention} hint="High & critical, unresolved" icon="alert" tone="#f43f5e"
             onClick={() => go("incidents", { status: "open" })} />
        <Kpi label="Open incidents" value={stats?.by_status.open} hint="Awaiting review" icon="list" tone="#fbbf24"
             onClick={() => go("incidents", { status: "open" })} />
        <Kpi label="Detected today" value={todayCount} hint="All severities" icon="zap" tone="#6d6af8"
             onClick={() => go("incidents", { status: "all" })} />
        <Kpi label="Resolved" value={stats?.by_status.resolved} hint="Handled by you" icon="shieldCheck" tone="#34d399"
             onClick={() => go("incidents", { status: "resolved" })} />
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[1.35fr_1fr]">
        <TriageQueue go={go} />
        <Card title="Active threats by severity" subtitle="Click a segment to filter incidents">
          {stats ? (
            <SeverityDonut counts={stats.active_by_level} onPick={(level) => go("incidents", { status: "open", risk_level: level })} />
          ) : <Skeleton className="h-36" />}
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[1.35fr_1fr]">
        <Card title="Activity, last 14 days" subtitle="Detections per day, by severity"
              action={<div className="hidden gap-3 text-[11px] text-mute sm:flex">{["critical", "high", "moderate", "low"].map((k) => (
                <span key={k} className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-sm" style={{ background: SEVERITY[k].color }} />{SEVERITY[k].label}</span>
              ))}</div>}>
          {stats ? <ActivityChart data={stats.timeline} onPick={() => go("incidents", { status: "all" })} /> : <Skeleton className="h-44" />}
        </Card>
        <Card title="What Sentinel is finding" subtitle="All-time detections by type">
          {stats ? <BarList rows={typeRows} onPick={(k) => go("incidents", { status: "all", incident_type: k })} /> : <Skeleton className="h-36" />}
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[1.35fr_1fr]">
        <Card title="Latest activity" subtitle="Everything Sentinel has recorded, newest first" bodyClass="!px-0 !pb-2"
              action={<button className="btn-quiet !py-1 text-xs" onClick={() => go("incidents", { status: "all" })}>View all <Icon name="chevR" size={14} /></button>}>
          {recent === null ? (
            <div className="space-y-2 px-5"><Skeleton className="h-10" /><Skeleton className="h-10" /><Skeleton className="h-10" /></div>
          ) : recent.length === 0 ? (
            <EmptyState icon="scan" title="Nothing recorded yet" hint="Scan a file or link, or start the agent, and detections will show up here." />
          ) : (
            <ul className="divide-y divide-line">
              {recent.map((i) => (
                <li key={i.id}>
                  <button onClick={() => openIncident(i.id, recentIds)} className="flex w-full items-center gap-3 px-5 py-2.5 text-left transition hover:bg-hover/60">
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: SEVERITY[i.risk_level]?.color }} />
                    <span className="min-w-0 flex-1 truncate font-mono text-[13px] text-ink">{truncate(i.target, 50)}</span>
                    <span className="hidden text-xs text-mute sm:block">{typeLabel(i)}</span>
                    <span className="w-16 shrink-0 text-right text-[11px] text-mute">{timeAgo(i.created_at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <QuickScan />
      </div>
    </div>
  );
}
