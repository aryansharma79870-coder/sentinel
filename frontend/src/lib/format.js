// Theme-aware colours: every value is a CSS variable, so Day/Night both work.
const c = (name, a) => (a === undefined ? `rgb(var(--${name}))` : `rgb(var(--${name}) / ${a})`);

export const SEVERITY = {
  critical: { label: "Critical", word: "CRITICAL", color: c("signal"), tint: c("signal", 0.12), rank: 4, text: "text-signal", code: "S4" },
  high:     { label: "High",     word: "HIGH",     color: c("high"),   tint: c("high", 0.12),   rank: 3, text: "text-high",   code: "S3" },
  moderate: { label: "Moderate", word: "MODERATE", color: c("mod"),    tint: c("mod", 0.14),    rank: 2, text: "text-mod",    code: "S2" },
  low:      { label: "Low",      word: "CLEAR",    color: c("safe"),   tint: c("safe", 0.12),   rank: 1, text: "text-safe",   code: "S1" },
};
export const SEVERITY_ORDER = ["critical", "high", "moderate", "low"];

export const STATUS = {
  open:           { label: "Open",         color: c("signal") },
  acknowledged:   { label: "Acknowledged", color: c("pen") },
  resolved:       { label: "Resolved",     color: c("safe") },
  false_positive: { label: "Not a threat", color: c("mute") },
};

export const TYPES = {
  phishing_url:    { label: "Phishing link",   scan: "Link check", icon: "globe",   short: "LINK" },
  malicious_file:  { label: "Malicious file",  scan: "File scan",  icon: "file",    short: "FILE" },
  process_anomaly: { label: "Process anomaly", scan: "Process",    icon: "cpu",     short: "PROC" },
  network_anomaly: { label: "Network anomaly", scan: "Network",    icon: "network", short: "NET" },
  ransomware:      { label: "Ransomware",      scan: "Tripwire",   icon: "lock",    short: "RANSOM" },
};

export const cssColor = c;

/** A clean scan is not a "phishing link"; call low-risk results what they are. */
export function typeLabel(incident) {
  const meta = TYPES[incident.incident_type];
  if (!meta) return (incident.incident_type || "Event").replace(/_/g, " ");
  return incident.risk_level === "low" ? meta.scan : meta.label;
}

export function caseNo(id) {
  return `SN-${String(id || "").replace(/-/g, "").slice(0, 6).toUpperCase()}`;
}

export function timeAgo(iso) {
  if (!iso) return "—";
  const secs = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (secs < 10) return "just now";
  if (secs < 60) return `${secs}s ago`;
  const m = Math.floor(secs / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function fmtDateTime(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, {
    day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

export function fmtClock(d = new Date()) {
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function shortDate(isoDate) {
  const d = new Date(`${isoDate}T00:00:00`);
  return d.toLocaleDateString(undefined, { day: "2-digit", month: "short" });
}

export function longDate(d = new Date()) {
  return d.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
}

export function truncate(text, n = 60) {
  const s = String(text ?? "");
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
