import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api.js";
import { caseNo, fmtBytes, fmtDateTime, timeAgo, truncate } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { Empty, PageHead, Panel, Skeleton, Spinner } from "../components/ui.jsx";

const KIND_LABEL = { file_hash: "File", domain: "Domain", program: "Program", connection: "Connection" };
const ACTION_LABEL = { quarantine: "Quarantine", kill: "End process", block_domain: "Block domain", block_ip: "Block address",
                       suspend: "Freeze program", resume: "Unfreeze program" };
const FOLDER_LABEL = { documents: "Documents", desktop: "Desktop", pictures: "Pictures" };

/** The ransomware tripwire: armed or not, and where its hidden decoys sit. */
function TripwirePanel() {
  const { version } = useApp();
  const [s, setS] = useState(null);
  useEffect(() => {
    let off = false;
    const get = () => api.tripwire().then((d) => !off && setS(d)).catch(() => !off && setS({ armed: false, decoys: [], reason: "Could not reach the backend." }));
    get();
    const t = setInterval(get, 15000);
    return () => { off = true; clearInterval(t); };
  }, [version]);
  const intact = s?.decoys?.filter((d) => d.intact).length ?? 0;
  return (
    <section className="marks relative mb-8 grid gap-6 border border-ink bg-sheet p-6 md:grid-cols-[auto_1fr] md:p-8">
      <div className="flex items-center gap-4">
        <span className={`relative flex h-14 w-14 items-center justify-center rounded-full border-2 ${s?.armed ? "border-safe" : "border-mute"}`}>
          {s?.armed && <span className="absolute inset-0 animate-ping rounded-full border border-safe opacity-30" />}
          <svg viewBox="-20 -20 40 40" width="26" height="26" fill="none" stroke="currentColor" strokeWidth="2.4"
               className={s?.armed ? "text-safe" : "text-mute"} aria-hidden="true">
            <rect x="-11" y="-3" width="22" height="17" rx="2" /><path d="M-7 -3 v-5 a7 7 0 0 1 14 0 v5" />
          </svg>
        </span>
        <div>
          <p className="label">Ransomware tripwire</p>
          <p className={`display text-[28px] font-[560] leading-none ${s === null ? "text-mute" : s.armed ? "text-safe" : "text-signal"}`}>
            {s === null ? "…" : s.armed ? "Armed" : "Not armed"}
          </p>
        </div>
      </div>
      <div className="min-w-0">
        <p className="max-w-3xl text-[14.5px] leading-relaxed text-ink2">
          Hidden decoy documents sit in your folders. Nobody ever opens them, so if one is encrypted, renamed or deleted, it is almost certainly
          ransomware. Sentinel then names the program that did it{s?.auto_suspend !== false ? ", freezes it on the spot" : ""} and opens a case.
        </p>
        {s && !s.armed && s.reason && <p className="mt-2 text-[13px] text-signal">{s.reason}</p>}
        {s?.decoys?.length > 0 && (
          <ul className="mt-4 grid gap-x-6 gap-y-1 sm:grid-cols-2">
            {s.decoys.map((d) => (
              <li key={d.path} className="flex min-w-0 items-baseline gap-2 text-[12.5px]">
                <span className={`num text-[10.5px] uppercase ${d.intact ? "text-safe" : "text-signal"}`}>{d.intact ? "● intact" : "● hit"}</span>
                <span className="text-mute">{FOLDER_LABEL[d.folder] || d.folder}</span>
                <span className="num min-w-0 truncate text-ink" title={d.path}>{d.path.split(/[\\/]/).pop()}</span>
              </li>
            ))}
          </ul>
        )}
        {s?.decoys?.length > 0 && (
          <p className="num mt-3 text-[11px] text-mute">
            {intact}/{s.decoys.length} intact · auto-freeze {s.auto_suspend ? "on" : "off"} · last report {s.seconds_since_report ?? "?"}s ago
          </p>
        )}
      </div>
    </section>
  );
}

export default function Response() {
  const { version, bump, pushToast, openIncident } = useApp();
  const [actions, setActions] = useState(null);
  const [rules, setRules] = useState(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [a, t] = await Promise.all([api.actions(), api.trustList()]);
      setActions(a.items); setRules(t.items); setError("");
    } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { load(); }, [load, version]);

  async function undo(a) {
    setBusy(a.id);
    try { const r = await api.undo(a.id); pushToast({ message: `Undone: ${r.summary}.` }); bump(); await load(); }
    catch (e) { pushToast({ message: e.message }); }
    finally { setBusy(""); }
  }

  async function removeRule(r) {
    setBusy(r.id);
    try { await api.deleteTrust(r.id); pushToast({ message: `Removed from the trust list: ${r.label}. It will alert again.` }); await load(); }
    catch (e) { pushToast({ message: e.message }); }
    finally { setBusy(""); }
  }

  const vault = (actions || []).filter((a) => a.kind === "quarantine" && a.status === "done");
  const blocks = (actions || []).filter((a) => (a.kind === "block_domain" || a.kind === "block_ip") && a.status === "done");

  return (
    <div>
      <PageHead no="07" title="Jail" kicker="Files locked away (quarantine), links and addresses blocked, and everything you have pardoned (your trust list). Everything here can be undone, except stopping a program." />

      {error && <p className="mb-4 border-l-4 border-signal px-3 py-2 text-[13px] text-signal">{error}</p>}

      <TripwirePanel />

      <div className="mb-8 grid grid-cols-2 border-y-2 border-ink md:grid-cols-4">
        {[
          ["In quarantine", actions ? vault.length : null],
          ["Active blocks", actions ? blocks.length : null],
          ["Trusted items", rules?.length],
          ["Detections auto-closed", rules ? rules.reduce((s, r) => s + r.hits, 0) : null],
        ].map(([k, v], i) => (
          <div key={k} className={`px-4 py-4 ${i ? "border-l border-rule" : ""}`}>
            <p className="label">{k}</p>
            <p className="num mt-1 text-[30px] font-semibold leading-none text-ink">{v ?? "…"}</p>
          </div>
        ))}
      </div>

      <div className="grid gap-6 xl:grid-cols-2">
        <Panel title="Quarantine vault" note="Files moved out of reach, stored encoded so they cannot run" bodyClass="">
          {actions === null ? <div className="p-5"><Skeleton className="h-20" /></div> : vault.length === 0 ? (
            <Empty glyph="▢" title="The vault is empty" hint="Open a file case found by the agent and choose “Quarantine file”." />
          ) : (
            <ul>
              {vault.map((a) => (
                <li key={a.id} className="grid grid-cols-[1fr_auto] gap-3 border-b border-rule px-5 py-3 last:border-0">
                  <button onClick={() => openIncident(a.incident_id)} className="min-w-0 text-left">
                    <span className="num block truncate text-[14px] font-semibold text-ink hover:underline">{a.details?.original_path?.split(/[\\/]/).pop()}</span>
                    <span className="num block truncate text-[11.5px] text-mute">{a.details?.original_path}</span>
                    <span className="block text-[12px] text-mute">{a.details?.size ? fmtBytes(a.details.size) : ""} · {timeAgo(a.created_at)} · by {a.created_by}</span>
                  </button>
                  <button className="btn-line self-center" disabled={!!busy} onClick={() => undo(a)}>{busy === a.id ? <Spinner /> : "↺"} Restore</button>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Blocks" note="Domains and addresses Sentinel treats as hostile" bodyClass="">
          {actions === null ? <div className="p-5"><Skeleton className="h-20" /></div> : blocks.length === 0 ? (
            <Empty glyph="⊘" title="Nothing blocked" hint="Open a link or network case and choose “Block”." />
          ) : (
            <ul>
              {blocks.map((a) => (
                <li key={a.id} className="grid grid-cols-[1fr_auto] gap-3 border-b border-rule px-5 py-3 last:border-0">
                  <button onClick={() => openIncident(a.incident_id)} className="min-w-0 text-left">
                    <span className="num block truncate text-[14px] font-semibold text-ink hover:underline">{a.details?.domain || a.details?.ip}</span>
                    <span className="block text-[12px] text-mute">
                      Sentinel blocklist{a.details?.firewall ? " · Windows Firewall" : ""}{a.details?.hosts ? " · hosts file" : ""}
                      {a.details?.firewall_reason && !a.details?.firewall ? ` · firewall not changed (${a.details.firewall_reason})` : ""}
                      {a.details?.hosts_reason && !a.details?.hosts ? ` · hosts not changed (${a.details.hosts_reason})` : ""}
                    </span>
                  </button>
                  <button className="btn-line self-center" disabled={!!busy} onClick={() => undo(a)}>{busy === a.id ? <Spinner /> : "↺"} Unblock</button>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Trust list" note="Detections matching these are closed automatically, without alerts" bodyClass="" className="xl:col-span-2">
          {rules === null ? <div className="p-5"><Skeleton className="h-20" /></div> : rules.length === 0 ? (
            <Empty glyph="✓" title="Nothing trusted yet" hint="When a detection is something you know is safe, open its case and choose “Trust this”. It will stop alerting." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left">
                <thead><tr className="border-b border-ink">
                  {["Kind", "What is trusted", "Why", "Closed since", "Added", ""].map((h) => <th key={h} className="label px-4 py-2 !text-ink">{h}</th>)}
                </tr></thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id} className="border-b border-rule align-top">
                      <td className="px-4 py-2.5 font-mono text-[11px] uppercase tracking-wider text-ink2">{KIND_LABEL[r.kind] || r.kind}</td>
                      <td className="max-w-[340px] px-4 py-2.5">
                        <p className="text-[13.5px] text-ink">{r.label}</p>
                        <p className="num truncate text-[11px] text-mute">{truncate(r.value, 70)}</p>
                      </td>
                      <td className="px-4 py-2.5 text-[13px] text-ink2">{r.note || <span className="text-mute">—</span>}</td>
                      <td className="num px-4 py-2.5 text-[13px] text-ink">{r.hits}</td>
                      <td className="px-4 py-2.5 text-[12px] text-mute">{fmtDateTime(r.created_at)}<br />{r.created_by} · {r.scope}</td>
                      <td className="px-4 py-2.5 text-right">
                        <button className="btn-ghost !py-1" disabled={!!busy} onClick={() => removeRule(r)}>{busy === r.id ? <Spinner /> : "✕"} Remove</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Action log" note="Everything done, newest first" bodyClass="" className="xl:col-span-2">
          {actions === null ? <div className="p-5"><Skeleton className="h-20" /></div> : actions.length === 0 ? (
            <Empty title="No actions yet" />
          ) : (
            <ul className="font-mono text-[12px]">
              {actions.map((a) => (
                <li key={a.id}>
                  <button onClick={() => openIncident(a.incident_id)} className="grid w-full grid-cols-[8.5rem_7.5rem_6rem_1fr] gap-3 border-b border-rule px-5 py-2 text-left hover:bg-stripe">
                    <span className="text-mute">{fmtDateTime(a.created_at)}</span>
                    <span className="text-ink2">{ACTION_LABEL[a.kind] || a.kind}</span>
                    <span className={a.status === "done" ? "text-safe" : "text-mute"}>{a.status === "done" ? "active" : "undone"}</span>
                    <span className="truncate text-ink">{a.summary} <span className="text-mute">· {caseNo(a.incident_id)}</span></span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
