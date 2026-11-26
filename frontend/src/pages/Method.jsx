import { useState } from "react";
import { api } from "../lib/api.js";
import { SEVERITY } from "../lib/format.js";
import { useApp } from "../state/AppState.jsx";
import { PageHead, Panel, Spinner } from "../components/ui.jsx";

const BANDS = [
  ["low", "0–24", "Clear", "Recorded in the register. No interruption."],
  ["moderate", "25–54", "Moderate", "Recorded and shown as suspicious. Verify before trusting it."],
  ["high", "55–79", "High", "Desktop alert, sound and a case on the docket."],
  ["critical", "80–100", "Critical", "Desktop alert that stays until dismissed."],
];

const ENGINES = [
  ["Files", [
    "Real type from the bytes, not the extension; double extensions and right-to-left tricks",
    "Your local threat list and the EICAR test file",
    "YARA rules that need context (download + run, macro + shell), not a lone word",
    "Scripts read for behaviour, including commands hidden in base64",
    "Office macros, remote templates and DDE; PDF auto-JavaScript and launch actions",
    "Archives inspected without extracting: hidden programs, passwords, zip-slip, bombs",
    "Programs: packers, writable code, injection, keylogging, hidden payloads",
    "Digital signatures verified by Windows itself",
  ]],
  ["Links", [
    "Who really owns the address; brand names placed in the wrong part",
    "Look-alike letters (Cyrillic, 0 for o), the '@' decoy, hidden IP notations",
    "Shorteners, free hosting, throwaway domains, risky extensions",
    "Machine-learning model trained on 235,795 real URLs",
    "Live, sandboxed fetch: redirects, certificate, password forms, hidden frames",
    "Google Safe Browsing and domain age when available",
  ]],
  ["Programs", [
    "Who started it: Office, PDF readers or web servers launching shells",
    "Command lines decoded and read: download-and-run, LOLBins, backup deletion, credential theft",
    "Where it runs from, and whether it impersonates a Windows process",
    "Developer tooling is recognised so ordinary automation is not flagged",
  ]],
  ["Network", [
    "Port meaning (reverse shells, Tor, RDP and SMB to the internet)",
    "Which program owns the connection: script hosts and Office reaching out",
    "Regular 'beacon' timing typical of remote-control malware",
    "Your local IP blocklist",
  ]],
];

const MEASURED = [
  ["Links, rules + ML (alert at moderate)", "75.4% of real phishing caught", "0.22% of legitimate home pages flagged", "held-out test split"],
  ["Links, rules only", "4.0% caught", "0.08% flagged", "rules are for precision and explanation"],
  ["Genuine Windows programs", "notepad, cmd, kernel32, explorer, certutil, curl…", "all score 0–5", "false-positive guard"],
  ["Running programs on a normal PC", "443 programs, 67 connections", "0 flagged", "previously 13–15 false alarms"],
];

const DRILLS = [
  ["process", "Suspicious program", "Word launches PowerShell"],
  ["network", "Command-and-control", "Outbound to port 4444"],
  ["file", "Disguised program", "invoice.pdf.exe"],
  ["url", "Phishing link", "Look-alike PayPal login"],
];

export default function Method() {
  const { pushToast } = useApp();
  const [busy, setBusy] = useState("");

  async function drill(type) {
    setBusy(type);
    try {
      await api.simulate(type);
      pushToast({ message: "Drill filed. It is labelled [SIMULATED] in the register so it is never mistaken for a real detection." });
    } catch (e) { pushToast({ message: e.message }); }
    finally { setBusy(""); }
  }

  return (
    <div className="space-y-12">
      <PageHead no="08" title="Method" kicker="How Sentinel decides what is dangerous. Every score is the sum of named findings, each worth stated points, so nothing is a black box: open any case file to see its ledger." />

      <section>
        <h2 className="label mb-4 !text-ink">The scale</h2>
        <div className="grid border-2 border-ink md:grid-cols-4">
          {BANDS.map(([lvl, range, name, what], i) => (
            <div key={lvl} className={`p-5 ${i ? "border-t border-rule md:border-l md:border-t-0" : ""}`}>
              <div className="h-2 w-full" style={{ background: SEVERITY[lvl].color }} />
              <p className="num mt-3 text-[13px] text-mute">{range}</p>
              <p className="display text-[30px] leading-tight" style={{ color: SEVERITY[lvl].color }}>{name}</p>
              <p className="mt-1 text-[14px] leading-snug text-ink2">{what}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="grid gap-x-10 gap-y-8 md:grid-cols-2">
        {ENGINES.map(([name, items], i) => (
          <div key={name}>
            <h3 className="flex items-baseline gap-3 border-b-2 border-ink pb-2">
              <span className="num text-[12px] text-signal">0{i + 1}</span>
              <span className="display text-[30px] text-ink">{name}</span>
            </h3>
            <ul className="mt-3 space-y-2">
              {items.map((t) => <li key={t} className="grid grid-cols-[1.2rem_1fr] text-[14.5px] leading-snug text-ink2"><span className="text-mute">—</span>{t}</li>)}
            </ul>
          </div>
        ))}
      </section>

      <section className="grid gap-6 lg:grid-cols-[1fr_1fr]">
        <Panel title="How a score is built">
          <ol className="space-y-3 text-[14.5px] leading-snug text-ink2">
            <li><b className="text-ink">Findings.</b> Each analyser files findings with points and a plain sentence.</li>
            <li><b className="text-ink">Caps.</b> Points are capped per category, so one noisy analyser cannot decide alone.</li>
            <li><b className="text-ink">Corroboration.</b> Weak clues (API names, generic script helpers) count only when something else is also wrong.</li>
            <li><b className="text-ink">Floors.</b> Hard evidence sets a minimum: your threat list or EICAR → 100; Google Safe Browsing → 70.</li>
            <li><b className="text-ink">Mitigation.</b> A signature verified by Windows, or a well-known site, reduces behavioural points. Never reputation, never your threat list, never filename disguises.</li>
          </ol>
        </Panel>
        <Panel title="Measured, not claimed" note="Full method in ml/DETECTION_EVAL.md" bodyClass="">
          <table className="w-full text-left">
            <tbody>
              {MEASURED.map(([what, a, b, note]) => (
                <tr key={what} className="border-b border-rule align-top last:border-0">
                  <td className="px-5 py-3 text-[14px] font-semibold text-ink">{what}<p className="font-mono text-[10.5px] font-normal uppercase tracking-wider text-mute">{note}</p></td>
                  <td className="px-3 py-3 text-[13.5px] text-ink2">{a}</td>
                  <td className="px-5 py-3 text-[13.5px] text-ink2">{b}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="border-t border-rule px-5 py-3 text-[12.5px] leading-relaxed text-mute">
            The legitimate URLs in the dataset are home pages only. No real-malware corpus was available, so file detection is
            reported as calibration, not as a detection rate.
          </p>
        </Panel>
      </section>

      <section>
        <Panel title="Drills" note="Create a labelled [SIMULATED] detection to watch the alert pipeline work. Development mode only.">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {DRILLS.map(([type, name, hint]) => (
              <button key={type} onClick={() => drill(type)} disabled={!!busy}
                      className="group border border-ink p-4 text-left transition-colors hover:bg-ink hover:text-paper disabled:opacity-50">
                <span className="label group-hover:!text-paper/70">Drill · {type}</span>
                <span className="display mt-1 block text-[22px] leading-tight">{busy === type ? <Spinner /> : name}</span>
                <span className="mt-1 block text-[13px] opacity-75">{hint}</span>
              </button>
            ))}
          </div>
        </Panel>
      </section>

      <section className="border-t-2 border-ink pt-4">
        <h2 className="label mb-2 !text-ink">Limits, stated plainly</h2>
        <p className="max-w-4xl text-[14.5px] leading-relaxed text-ink2">
          Sentinel is a user-mode monitor and static analyser, not a kernel-level antivirus. It does not run files in a sandbox,
          and it cannot see inside encrypted traffic. A clean result is never proof of safety. Weights are heuristics validated on
          one public dataset; check them against your own data before relying on them.
        </p>
      </section>
    </div>
  );
}
