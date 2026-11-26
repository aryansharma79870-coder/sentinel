# Detection evaluation

How well Sentinel's detectors work, what was measured, and what was **not**.
Re-run the URL numbers with `ml/evaluate_url_rules.py` (reports in `ml/rules_eval_*.json`).

## URL engine, offline (measured on real data)

Dataset: PhiUSIIL (UCI #967, CC BY 4.0), 235,795 labelled URLs. The split reproduces
`train_url_model.py` exactly (grouped by registered domain, seed 42). Weights were
tuned on the **train** split; the **test** split was run once afterwards.

| Held-out test split (4,000 + 4,000) | Phishing caught | Legit home pages flagged | Precision |
|---|---:|---:|---:|
| Rules only (alert at 25 = moderate) | 4.0% | 0.08% | 98.2% |
| **Rules + ML (alert at 25 = moderate)** | **75.4%** | **0.22%** | **99.7%** |
| Rules + ML (alert at 55 = high) | 13.7% | 0.00% | 100% |

Train split gave 76.6% / 0.30%, so the result is stable (no sign of overfitting).

Reading this correctly:
* **Rules alone catch only ~4% of real phishing offline.** Most phishing URLs show no
  structural tell. The rules are a *precision* tool (almost no false alarms) and an
  explanation tool; the ML model does the generic detection.
* A confident ML score on its own reaches **moderate**, not **high**. Reaching high
  needs corroboration (impersonation, redirect, page content, Safe Browsing).
* The dataset's legitimate class is ~135k **home pages**, all `https`, so
  "legit pages flagged" is for home pages only and `no_https` looks perfect (100%
  precision) only because of that bias. Do not read it as real-world precision.
* Real phishing in the set skews toward older campaigns.

Fixes driven by the measurement: the entropy-based "random domain" rule was 48% precise
(a coin flip) and was removed; the digit/consonant-run version is 94% precise.
ML scoring was raised so a confident score can alert on its own.

## Files (calibration against real software, not a detection rate)

No malware corpus is bundled, so a detection rate is **not** claimed. What was checked:

* Genuine Windows programs (`notepad`, `cmd`, `calc`, `kernel32.dll`, `explorer`, `svchost`,
  `powershell`, `curl`, `certutil`, Python) all score **0–5 (low)**. The first draft flagged
  `kernel32.dll` at 66 and `explorer.exe` at 77, which is why API names now count only with
  corroboration, signatures are verified by Windows, and generic JS helpers are ignored.
* A minified web bundle scores low; normal ZIP/DOCX/PDF/PNG files are no longer penalised for
  entropy or "mismatched" ZIP types.
* Synthetic malicious samples (EICAR, download cradles, encoded PowerShell, macro documents,
  PDF auto-JavaScript, disguised and password-protected archives, zip-slip, embedded PE) all
  score at least moderate, mostly high or critical.

## Processes and network (measured on this machine)

Before: 13–15 of 443 normal processes flagged (every `powershell.exe` / `cmd.exe`).
After: **0 of 443 programs and 0 of 67 connections flagged** while real malicious patterns in
the unit tests (Office -> PowerShell, encoded commands, LOLBins, `svchost.exe` from Temp,
beaconing) still score high.

## Short-lived process capture (measured on this machine)

The agent used to poll the process list every 4 seconds, so anything that started
and exited in between was invisible. It now asks Windows for process-creation events
(`agent/process_events.py`). Measured with `agent/measure_process_capture.py`: 60 harmless
probe processes, both methods watching the very same processes, without administrator rights
(WMI-events mode):

| Process lifetime | Old 4 s polling | New event watcher |
|---|---:|---:|
| 0.1 s | 0% | 10% |
| 0.3 s | 20% | 50% |
| 0.7 s | 20% | 100% |
| 1.5 s | 20% | 100% |
| 3.0 s | 40% | 100% |
| 6.0 s | 100% | 100% |
| **All** | **33%** | **77%** |

Live check with the real agent: three suspicious commands living ~1.1 s each were all
caught, reported and raised a desktop alert (3/3).

Limit: without administrator rights WMI checks every 0.5 s, so processes shorter than that
can still be missed. Run the agent as administrator to use the kernel trace
(`Win32_ProcessStartTrace`), which reports every process however short (not measured here,
because this machine was not running as administrator).

## Not measured / known limits

* Live checks (redirects, TLS, page content) were tested against a local test server and
  unit fixtures, not a corpus of live phishing sites (those pages are short-lived).
* VirusTotal and Google Safe Browsing were not exercised in these runs.
* File analysis has no real-malware detection rate. Treat the synthetic results as regression
  tests, not accuracy.
* Authenticode verification needs Windows. A valid signature lowers suspicion; it does not prove
  safety (certificates are stolen), and it never lowers reputation matches or your own threat list.
* Weights are heuristics. Validate them against your own labelled data before relying on them.
