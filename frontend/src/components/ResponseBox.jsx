import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api.js";
import { timeAgo } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { Spinner } from "./ui.jsx";

const EXPLAIN = {
  quarantine: "Moves the file into Sentinel's vault, encoded so it cannot run. You can restore it later.",
  kill: "Ends the program right now. This cannot be undone.",
  block_domain: "Adds the domain to Sentinel's blocklist (and the Windows hosts file when running as administrator). Undoable.",
  block_ip: "Adds the address to Sentinel's blocklist (and a Windows Firewall rule when running as administrator). Undoable.",
  suspend: "Freezes the program where it is: it keeps its memory but cannot run, write or encrypt anything. Undo by unfreezing.",
  resume: "Lets the frozen program run again and marks this case harmless. Only do this if you know the program.",
  trust: "Closes this case and every future detection of the same thing automatically. Remove it any time on the Response page.",
};

const VERB = { quarantine: "Quarantined", kill: "Stopped", block_domain: "Blocked", block_ip: "Blocked", suspend: "Frozen", resume: "Unfrozen" };
// Plain labels: the theme never hides what a button does.
const LABEL = {
  quarantine: "Quarantine file",
  kill: "Stop program",
  block_domain: "Block domain",
  block_ip: "Block address",
  suspend: "Freeze program",
  resume: "Unfreeze (harmless)",
  trust: "Pardon and trust",
};

/** "Respond" panel inside a case file: act on the threat, or trust it. */
export default function ResponseBox({ incident }) {
  const { version, bump, pushToast } = useApp();
  const [info, setInfo] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api.responseFor(incident.id).then(setInfo).catch((e) => setError(e.message));
  }, [incident.id]);
  useEffect(() => { load(); }, [load, version]);
  useEffect(() => { setConfirm(null); setNote(""); setError(""); }, [incident.id]);

  async function run(kind) {
    setBusy(kind); setError("");
    try {
      if (kind === "trust") {
        const r = await api.trust(incident.id, note.trim());
        pushToast({ message: `Trusted. Future detections of ${r.label} will be closed automatically.` });
      } else {
        const a = await api.act(incident.id, kind);
        pushToast({ message: a.summary.charAt(0).toUpperCase() + a.summary.slice(1) + "." });
      }
      setConfirm(null); setNote("");
      bump(); load();
    } catch (e) { setError(e.message); }
    finally { setBusy(""); }
  }

  async function undo(actionId) {
    setBusy(actionId); setError("");
    try { const a = await api.undo(actionId); pushToast({ message: `Undone: ${a.summary}.` }); bump(); load(); }
    catch (e) { setError(e.message); }
    finally { setBusy(""); }
  }

  if (!info) return <p className="font-mono text-[12px] text-mute"><Spinner /> loading actions</p>;

  const done = info.actions || [];
  const active = done.filter((a) => a.status === "done");

  return (
    <div className="space-y-4">
      {info.closed_by_rule && (
        <p className="border-l-4 border-safe bg-safe/10 px-3 py-2 text-[13.5px] text-ink">
          Closed automatically by your trust list: <b>{info.closed_by_rule.label}</b>
          {info.closed_by_rule.note ? <> · “{info.closed_by_rule.note}”</> : null}
        </p>
      )}
      {!info.closed_by_rule && info.trusted_rule && (
        <p className="border-l-4 border-safe bg-safe/10 px-3 py-2 text-[13.5px] text-ink">
          On your trust list: <b>{info.trusted_rule.label}</b> ({info.trusted_rule.hits} later detection{info.trusted_rule.hits === 1 ? "" : "s"} closed).
        </p>
      )}

      <div className="flex flex-wrap gap-2">
        {info.available.filter((a) => !(a.kind === "trust" && info.trusted_rule)).map((a) => {
          const isDone = active.some((x) => x.kind === a.kind);
          return (
            <button key={a.kind} disabled={!a.enabled || isDone || !!busy}
                    onClick={() => setConfirm(confirm === a.kind ? null : a.kind)}
                    title={a.why || EXPLAIN[a.kind]}
                    className={a.kind === "trust" ? "btn-line" : a.kind === "kill" ? "btn-signal" : "btn-ink"}>
              {busy === a.kind ? <Spinner /> : null}
              {isDone ? `${VERB[a.kind] || "Done"} ✓` : (LABEL[a.kind] || a.label)}
            </button>
          );
        })}
      </div>
      {info.available.filter((a) => !a.enabled && a.why).map((a) => (
        <p key={a.kind} className="text-[12.5px] text-mute">— {a.label}: {a.why}</p>
      ))}

      {confirm && (
        <div className="animate-rise border border-ink bg-paper p-4">
          <p className="text-[14px] text-ink">{EXPLAIN[confirm]}</p>
          {confirm === "trust" && (
            <>
              <p className="mt-1 text-[13px] text-ink2">
                Trusting: <b>{info.available.find((a) => a.kind === "trust")?.target}</b>
              </p>
              <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} placeholder="Why is it safe? (optional, kept on record)"
                     className="field mt-3" />
            </>
          )}
          <div className="mt-3 flex gap-2">
            <button className={confirm === "kill" ? "btn-signal" : "btn-ink"} disabled={!!busy} onClick={() => run(confirm)}>
              {busy ? <Spinner /> : null} Confirm
            </button>
            <button className="btn-ghost" onClick={() => setConfirm(null)}>Cancel</button>
          </div>
        </div>
      )}

      {error && <p role="alert" className="border-l-4 border-signal bg-signal/10 px-3 py-2 text-[13.5px] text-signal">{error}</p>}

      {done.length > 0 && (
        <div>
          <p className="label mb-1.5">Actions taken</p>
          <ul className="space-y-1.5">
            {done.map((a) => (
              <li key={a.id} className="flex flex-wrap items-baseline gap-x-2 text-[13.5px]">
                <span className={`num text-[11px] uppercase ${a.status === "done" ? "text-safe" : "text-mute"}`}>{a.status === "done" ? "● active" : "○ undone"}</span>
                <span className={a.status === "done" ? "text-ink" : "text-mute line-through decoration-rule"}>{a.summary}</span>
                <span className="num text-[11px] text-mute">{timeAgo(a.created_at)}</span>
                {a.status === "done" && a.reversible && (
                  <button className="link font-mono text-[11px] uppercase tracking-wider text-ink2" disabled={!!busy} onClick={() => undo(a.id)}>
                    {busy === a.id ? <Spinner /> : null}{a.kind === "quarantine" ? "Restore file" : a.kind === "suspend" ? "Unfreeze" : "Undo"}
                  </button>
                )}
                {a.details?.firewall_reason && a.status === "done" && <span className="w-full text-[11.5px] text-mute">Firewall: {a.details.firewall_reason}</span>}
                {a.details?.hosts_reason && a.status === "done" && <span className="w-full text-[11.5px] text-mute">Hosts file: {a.details.hosts_reason}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
