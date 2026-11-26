import { useEffect, useMemo, useRef, useState, useCallback } from "react";
import { io } from "socket.io-client";

const BACKEND_URL = "http://localhost:8000";
const TOKEN_KEY = "sentinel_token";

// Attach the stored JWT to every authenticated API call. A 401 means the
// token is missing or expired, so the session is cleared and the login page
// is shown again.
async function apiFetch(path, options = {}) {
  const token = localStorage.getItem(TOKEN_KEY);
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${BACKEND_URL}${path}`, { ...options, headers });

  if (res.status === 401) {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem("sentinel_email");
    window.location.reload();
  }
  return res;
}

// ─── Detector configuration ────────────────────────────────────────────────────
// These flags describe which detectors the agent is configured to run.
// They are NOT a live health check: the agent has no heartbeat endpoint yet.
const MONITOR_STATUS = {
  network: true,
  process: true,
  file: true,
  url: true,
};

// ─── Risk colour map ───────────────────────────────────────────────────────────
const RISK = {
  low:      { label: "Low",      dot: "#34d399", text: "#34d399", bg: "rgba(52,211,153,0.08)",  border: "rgba(52,211,153,0.2)"  },
  moderate: { label: "Moderate", dot: "#fbbf24", text: "#fbbf24", bg: "rgba(251,191,36,0.08)",  border: "rgba(251,191,36,0.2)"  },
  high:     { label: "High",     dot: "#f97316", text: "#f97316", bg: "rgba(249,115,22,0.08)",  border: "rgba(249,115,22,0.2)"  },
  critical: { label: "Critical", dot: "#ef4444", text: "#ef4444", bg: "rgba(239,68,68,0.08)",   border: "rgba(239,68,68,0.2)"   },
};

// ─── SVG icon set ─────────────────────────────────────────────────────────────
const Icon = {
  shield:  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.25C17.25 22.15 21 17.25 21 12V7z"/></svg>,
  globe:   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>,
  file:    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>,
  cpu:     <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>,
  wifi:    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>,
  alert:   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>,
  eye:     <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>,
  scan:    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>,
  activity:<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>,
  x:       <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>,
  logout:  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>,
  lock:    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>,
  user:    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>,
  mail:    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>,
  check:   <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>,
  upload:  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.3"/></svg>,
};

// ─── Helpers ──────────────────────────────────────────────────────────────────
function riskConfig(level) {
  return RISK[level] || { label: level || "Unknown", dot: "#71717a", text: "#a1a1aa", bg: "rgba(113,113,122,0.08)", border: "rgba(113,113,122,0.2)" };
}

function formatTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (isNaN(d)) return "—";
  return d.toLocaleString("en-IN", { dateStyle: "short", timeStyle: "short" });
}

function incidentIcon(type) {
  const t = (type || "").toLowerCase();
  if (t.includes("url") || t.includes("phishing")) return Icon.globe;
  if (t.includes("file")) return Icon.file;
  if (t.includes("process")) return Icon.cpu;
  if (t.includes("network")) return Icon.wifi;
  return Icon.alert;
}

// ─── Risk badge ───────────────────────────────────────────────────────────────
function RiskBadge({ level }) {
  const c = riskConfig(level);
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: 6,
      padding: "3px 10px", borderRadius: 6,
      background: c.bg, border: `1px solid ${c.border}`,
      color: c.text, fontSize: 11, fontWeight: 600, letterSpacing: "0.03em",
      whiteSpace: "nowrap",
    }}>
      <span style={{ width: 6, height: 6, borderRadius: "50%", background: c.dot, flexShrink: 0 }} />
      {c.label}
    </span>
  );
}

// ─── Lifecycle status badge ───────────────────────────────────────────────────
const STATUS_STYLE = {
  open:          { label: "Open",          dot: "#f59e0b", text: "#fbbf24", bg: "rgba(245,158,11,0.08)", border: "rgba(245,158,11,0.25)" },
  acknowledged:  { label: "Acknowledged",  dot: "#60a5fa", text: "#93c5fd", bg: "rgba(96,165,250,0.08)", border: "rgba(96,165,250,0.25)" },
  resolved:      { label: "Resolved",      dot: "#34d399", text: "#6ee7b7", bg: "rgba(52,211,153,0.08)", border: "rgba(52,211,153,0.25)" },
  false_positive:{ label: "False positive",dot: "#a1a1aa", text: "#a1a1aa", bg: "rgba(161,161,170,0.08)", border: "rgba(161,161,170,0.2)" },
};

function StatusBadge({ status }) {
  const c = STATUS_STYLE[status] || STATUS_STYLE.open;
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: 5,
      padding: "2px 8px", borderRadius: 5,
      background: c.bg, border: `1px solid ${c.border}`,
      color: c.text, fontSize: 10, fontWeight: 600, letterSpacing: "0.03em",
      whiteSpace: "nowrap",
    }}>
      <span style={{ width: 5, height: 5, borderRadius: "50%", background: c.dot, flexShrink: 0 }} />
      {c.label}
    </span>
  );
}

// ─── Shared card ──────────────────────────────────────────────────────────────
function Card({ children, style = {} }) {
  return (
    <div style={{
      background: "#111318", border: "1px solid #1e2028",
      borderRadius: 12, ...style
    }}>
      {children}
    </div>
  );
}

// ─── Network Processing Visualizer ──────────────────────────────────────────
function NetworkVisualizer() {
  const [hoveredNode, setHoveredNode] = useState(null);
  const [activeFilter, setActiveFilter] = useState("all");

  const NODES = [
    {
      id: "postgres",
      name: "PostgreSQL Database",
      type: "local",
      role: "Incidents & User Database",
      x: 160, y: 110,
      ip: "127.0.0.1:5432",
      proto: "TCP / SQL Wire",
      loc: "Local Loopback (localhost)",
      status: "Trusted",
      color: "#34d399",
      icon: "🗄️",
      bytes: "1.4 MB",
      latency: "< 1 ms",
      desc: "Stores persistent security incidents, scan audit logs, and authorized user credentials."
    },
    {
      id: "redis",
      name: "Redis Pub/Sub & Cache",
      type: "local",
      role: "WebSocket Live Alert Transport",
      x: 160, y: 310,
      ip: "127.0.0.1:6379",
      proto: "TCP / RESP IPC",
      loc: "Local Loopback (localhost)",
      status: "Trusted",
      color: "#34d399",
      icon: "⚡",
      bytes: "820 KB",
      latency: "< 1 ms",
      desc: "Message broker that fans out newly detected threats to connected dashboards."
    },
    {
      id: "gateway",
      name: "Default Network Gateway",
      type: "local",
      role: "Local LAN Router & NAT",
      x: 310, y: 70,
      ip: "192.168.1.1:80",
      proto: "TCP / IP Routing",
      loc: "Local Subnet Gateway",
      status: "Safe",
      color: "#34d399",
      icon: "📡",
      bytes: "4.8 MB",
      latency: "2 ms",
      desc: "Default router interface handling packet routing between your laptop and external WAN servers."
    },
    {
      id: "gsb",
      name: "Google Safe Browsing API",
      type: "cloud",
      role: "Cloud URL Reputation Feed",
      x: 590, y: 70,
      ip: "safebrowsing.googleapis.com:443",
      proto: "HTTPS / TLS 1.3",
      loc: "Google Cloud (Mountain View, USA)",
      status: "Monitored",
      color: "#60a5fa",
      icon: "🌐",
      bytes: "64 KB",
      latency: "38 ms",
      desc: "Queries Google's global malware and social engineering list whenever a URL is intercepted."
    },
    {
      id: "groq",
      name: "Groq AI Report Engine",
      type: "cloud",
      role: "Incident Intelligence Generator",
      x: 740, y: 110,
      ip: "api.groq.com:443",
      proto: "HTTPS / REST API",
      loc: "Groq Cloud (Sunnyvale, USA)",
      status: "Monitored",
      color: "#818cf8",
      icon: "🤖",
      bytes: "—",
      latency: "—",
      desc: "Generates plain-English incident reports and remediation steps from the scan evidence."
    },
    {
      id: "vt",
      name: "VirusTotal Engine",
      type: "cloud",
      role: "Multi-Engine AV Hash Lookup",
      x: 740, y: 310,
      ip: "www.virustotal.com:443",
      proto: "HTTPS / REST v3",
      loc: "Cloudflare Anycast (Dublin, IE)",
      status: "Monitored",
      color: "#60a5fa",
      icon: "🔍",
      bytes: "92 KB",
      latency: "52 ms",
      desc: "Compares file SHA-256 fingerprints against VirusTotal's aggregated antivirus engines without uploading raw files."
    },
    {
      id: "dns",
      name: "DNS Public Resolver",
      type: "cloud",
      role: "Domain Name Query Service",
      x: 450, y: 350,
      ip: "8.8.8.8:53 / 1.1.1.1:53",
      proto: "DNS / UDP 53",
      loc: "Global Anycast Network",
      status: "Monitored",
      color: "#34d399",
      icon: "🏷️",
      bytes: "18 KB",
      latency: "14 ms",
      desc: "Resolves scanned domains and supplies DNS records for URL risk analysis."
    },
    {
      id: "c2",
      name: "Example C2 Destination",
      type: "threats",
      role: "Illustrative Threat Example",
      x: 300, y: 350,
      ip: "198.51.100.24:4444",
      proto: "TCP Raw Socket",
      loc: "Documentation-range address (RFC 5737)",
      status: "EXAMPLE ONLY",
      color: "#ef4444",
      icon: "🚨",
      bytes: "—",
      latency: "—",
      desc: "Static example of how a flagged Command-and-Control destination is drawn. This node is not a live detection and does not represent traffic observed on this machine."
    }
  ];

  const LAPTOP = {
    x: 450, y: 210,
    name: "Your Laptop (Sentinel Host)",
    ip: "127.0.0.1 / 192.168.1.105",
    os: "Windows 11 / 10",
    sensors: "Clipboard URL, file watcher, process polling, port checks",
    status: "Local Host",
    desc: "Host system running the Sentinel background agent, FastAPI engine, and live React dashboard."
  };

  const filteredNodes = NODES.filter(n => {
    if (activeFilter === "all") return true;
    if (activeFilter === "threats") return n.type === "threats";
    if (activeFilter === "cloud") return n.type === "cloud";
    if (activeFilter === "local") return n.type === "local";
    return true;
  });

  return (
    <Card style={{ padding: 22 }}>
      {/* Visualizer header & filter bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>Network Path Illustration</p>
            <span style={{
              fontSize: 9, fontWeight: 700, letterSpacing: "0.08em", padding: "2px 6px",
              borderRadius: 4, background: "rgba(251,191,36,0.12)", color: "#fbbf24",
              border: "1px solid rgba(251,191,36,0.3)",
            }}>ILLUSTRATIVE — NOT LIVE</span>
          </div>
          <p style={{ fontSize: 11, color: "#52525b", margin: "2px 0 0" }}>
            Static diagram of Sentinel's components. Traffic actually observed on this host is listed in the Network Connections panel.
          </p>
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          {[
            { id: "all", label: "All Destinations" },
            { id: "threats", label: "Threat Example" },
            { id: "cloud", label: "Cloud APIs" },
            { id: "local", label: "Local Services" },
          ].map(f => (
            <button key={f.id} onClick={() => setActiveFilter(f.id)}
              style={{
                padding: "5px 10px", borderRadius: 6, border: "none", fontSize: 11, fontWeight: 500, cursor: "pointer",
                background: activeFilter === f.id ? "#6366f1" : "#1a1b22",
                color: activeFilter === f.id ? "white" : "#a1a1aa",
                transition: "all 0.15s"
              }}>
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* SVG Canvas Map */}
      <div style={{ position: "relative", width: "100%", background: "#0a0b0f", borderRadius: 12, border: "1px solid #1a1b1f", overflow: "hidden" }}>
        <svg viewBox="0 0 900 420" style={{ width: "100%", height: 420, display: "block" }}>
          <defs>
            <radialGradient id="laptopGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#6366f1" stopOpacity="0.3" />
              <stop offset="100%" stopColor="#6366f1" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="threatGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#ef4444" stopOpacity="0.4" />
              <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
            </radialGradient>
          </defs>

          {/* Connection Lines with Animated Flowing Particles */}
          {filteredNodes.map(node => {
            const isThreat = node.type === "threats";
            const isHovered = hoveredNode?.id === node.id;
            return (
              <g key={node.id}>
                {/* Background Line */}
                <line
                  x1={LAPTOP.x} y1={LAPTOP.y}
                  x2={node.x} y2={node.y}
                  stroke={isThreat ? "rgba(239,68,68,0.3)" : "rgba(99,102,241,0.2)"}
                  strokeWidth={isHovered ? 3 : 1.5}
                />
                {/* Flowing Animated Particle Line */}
                <line
                  x1={LAPTOP.x} y1={LAPTOP.y}
                  x2={node.x} y2={node.y}
                  stroke={isThreat ? "#ef4444" : (isHovered ? "#818cf8" : "rgba(99,102,241,0.7)")}
                  strokeWidth={isHovered ? 2.5 : 1.5}
                  className={isThreat ? "network-flow-threat" : "network-flow-safe"}
                />
              </g>
            );
          })}

          {/* Central Laptop Node */}
          <g style={{ cursor: "pointer" }}
            onMouseEnter={() => setHoveredNode({ isLaptop: true, ...LAPTOP })}
            onMouseLeave={() => setHoveredNode(null)}>
            <circle cx={LAPTOP.x} cy={LAPTOP.y} r={46} fill="url(#laptopGlow)" />
            <circle cx={LAPTOP.x} cy={LAPTOP.y} r={32} fill="#181a24" stroke="#6366f1" strokeWidth={2.5} />
            <text x={LAPTOP.x} y={LAPTOP.y - 4} textAnchor="middle" fontSize={18}>💻</text>
            <text x={LAPTOP.x} y={LAPTOP.y + 14} textAnchor="middle" fill="#f4f4f5" fontSize={10} fontWeight="700">YOUR LAPTOP</text>
            <text x={LAPTOP.x} y={LAPTOP.y + 44} textAnchor="middle" fill="#818cf8" fontSize={9} fontWeight="600">Sentinel Host</text>
          </g>

          {/* Destination Nodes */}
          {filteredNodes.map(node => {
            const isHovered = hoveredNode?.id === node.id;
            const isThreat = node.type === "threats";
            return (
              <g key={node.id} style={{ cursor: "pointer" }}
                onMouseEnter={() => setHoveredNode(node)}
                onMouseLeave={() => setHoveredNode(null)}>
                {isThreat && (
                  <circle cx={node.x} cy={node.y} r={38} fill="url(#threatGlow)" className="node-pulse" />
                )}
                <circle
                  cx={node.x} cy={node.y} r={isHovered ? 24 : 20}
                  fill="#111318"
                  stroke={node.color}
                  strokeWidth={isHovered ? 3 : 2}
                  style={{ transition: "all 0.2s" }}
                />
                <text x={node.x} y={node.y + 4} textAnchor="middle" fontSize={13}>{node.icon}</text>
                {/* Node Label */}
                <text x={node.x} y={node.y + 32} textAnchor="middle" fill="#d4d4d8" fontSize={10} fontWeight="600">
                  {node.name.length > 20 ? node.name.slice(0, 18) + "..." : node.name}
                </text>
                <text x={node.x} y={node.y + 43} textAnchor="middle" fill={node.color} fontSize={9}>
                  {node.ip}
                </text>
              </g>
            );
          })}
        </svg>

        {/* Hover Details Panel */}
        <div style={{
          position: "absolute", bottom: 14, left: 14, right: 14,
          background: "rgba(17,19,24,0.95)", border: `1px solid ${hoveredNode?.color || "#27272a"}`,
          borderRadius: 10, padding: "14px 18px", backdropFilter: "blur(8px)",
          boxShadow: "0 10px 25px rgba(0,0,0,0.5)",
          display: "flex", justifyContent: "space-between", alignItems: "center",
          transition: "border-color 0.2s"
        }}>
          {hoveredNode ? (
            hoveredNode.isLaptop ? (
              <div style={{ width: "100%" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ fontSize: 16 }}>💻</span>
                    <span style={{ fontSize: 13, fontWeight: 700, color: "#f4f4f5" }}>{hoveredNode.name}</span>
                    <span style={{ fontSize: 11, padding: "2px 8px", borderRadius: 4, background: "rgba(99,102,241,0.15)", color: "#818cf8", fontWeight: 600 }}>ILLUSTRATIVE VIEW</span>
                  </div>
                  <span style={{ fontSize: 11, color: "#a1a1aa", fontWeight: 600 }}>● Diagram, not live capture</span>
                </div>
                <p style={{ fontSize: 11, color: "#a1a1aa", margin: "2px 0 4px" }}>{hoveredNode.desc}</p>
                <div style={{ display: "flex", gap: 18, fontSize: 10, color: "#71717a", marginTop: 4 }}>
                  <span>OS: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.os}</strong></span>
                  <span>IP: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.ip}</strong></span>
                  <span>Sensors: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.sensors}</strong></span>
                </div>
              </div>
            ) : (
              <div style={{ width: "100%" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ fontSize: 16 }}>{hoveredNode.icon}</span>
                    <span style={{ fontSize: 13, fontWeight: 700, color: "#f4f4f5" }}>{hoveredNode.name}</span>
                    <span style={{
                      fontSize: 10, fontWeight: 700, padding: "2px 8px", borderRadius: 4,
                      background: `${hoveredNode.color}18`, color: hoveredNode.color, border: `1px solid ${hoveredNode.color}40`
                    }}>
                      {hoveredNode.status}
                    </span>
                  </div>
                  <span style={{ fontSize: 11, color: "#a1a1aa" }}>{hoveredNode.role}</span>
                </div>
                <p style={{ fontSize: 11, color: hoveredNode.type === "threats" ? "#fca5a5" : "#a1a1aa", margin: "2px 0 6px", lineHeight: 1.5 }}>
                  {hoveredNode.desc}
                </p>
                <div style={{ display: "flex", gap: 18, fontSize: 10, color: "#71717a", paddingTop: 4, borderTop: "1px solid #1e2028" }}>
                  <span>Endpoint: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.ip}</strong></span>
                  <span>Protocol: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.proto}</strong></span>
                  <span>Location: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.loc}</strong></span>
                  <span>Example latency: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.latency}</strong></span>
                  <span>Example volume: <strong style={{ color: "#d4d4d8" }}>{hoveredNode.bytes}</strong></span>
                </div>
              </div>
            )
          ) : (
            <div style={{ display: "flex", alignItems: "center", gap: 10, color: "#71717a", fontSize: 12 }}>
              <span style={{ fontSize: 16 }}>👆</span>
              <span>Hover over any node to inspect the illustrative component details. For real connections, use the Network Connections panel.</span>
            </div>
          )}
        </div>
      </div>
    </Card>
  );
}

// ─── Stat card ────────────────────────────────────────────────────────────────
function StatCard({ icon, label, value, sub, accent = "#6366f1" }) {
  return (
    <Card style={{ padding: "20px 22px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <p style={{ fontSize: 10, color: "#52525b", textTransform: "uppercase", letterSpacing: "0.1em", marginBottom: 10 }}>{label}</p>
          <p style={{ fontSize: 28, fontWeight: 700, color: "#f4f4f5", lineHeight: 1 }}>{value}</p>
          {sub && <p style={{ fontSize: 11, color: "#52525b", marginTop: 6 }}>{sub}</p>}
        </div>
        <div style={{
          width: 38, height: 38, borderRadius: 10,
          background: `${accent}18`, display: "flex", alignItems: "center", justifyContent: "center",
          color: accent,
        }}>
          <div style={{ width: 18, height: 18 }}>{icon}</div>
        </div>
      </div>
    </Card>
  );
}

// ═══════════════════════════════════════════════════════════════════
// LOGIN PAGE
// ═══════════════════════════════════════════════════════════════════
function LoginPage({ onLogin }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const endpoint = mode === "login" ? "/auth/login" : "/auth/register";
      const body = mode === "login"
        ? { email, password }
        : { email, password, full_name: name };

      const res = await fetch(`${BACKEND_URL}${endpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        // FastAPI validation errors (422) return `detail` as a list of objects.
        const detail = Array.isArray(data.detail)
          ? data.detail.map(d => d.msg).join("; ")
          : data.detail;
        throw new Error(detail || "Authentication failed");
      }
      localStorage.setItem("sentinel_token", data.access_token);
      localStorage.setItem("sentinel_email", email);
      onLogin(data.access_token, email);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const inputStyle = {
    width: "100%", padding: "11px 14px 11px 42px",
    background: "#0d0e12", border: "1px solid #1e2028",
    borderRadius: 8, color: "#f4f4f5", fontSize: 14, outline: "none",
    boxSizing: "border-box", transition: "border-color 0.15s",
  };

  return (
    <div style={{
      minHeight: "100vh", background: "#0a0b0f",
      display: "flex", alignItems: "center", justifyContent: "center",
      fontFamily: "'Inter', -apple-system, sans-serif",
    }}>
      {/* Background gradient orbs */}
      <div style={{
        position: "fixed", top: "20%", left: "30%",
        width: 600, height: 600, borderRadius: "50%",
        background: "radial-gradient(circle, rgba(99,102,241,0.06) 0%, transparent 70%)",
        pointerEvents: "none",
      }} />

      <div style={{ width: "100%", maxWidth: 400, padding: "0 24px" }}>
        {/* Logo */}
        <div style={{ textAlign: "center", marginBottom: 36 }}>
          <div style={{
            width: 52, height: 52, borderRadius: 14,
            background: "linear-gradient(135deg, #6366f1, #4f46e5)",
            display: "inline-flex", alignItems: "center", justifyContent: "center",
            color: "white", marginBottom: 16,
          }}>
            <div style={{ width: 26, height: 26 }}>{Icon.shield}</div>
          </div>
          <h1 style={{ fontSize: 22, fontWeight: 700, color: "#f4f4f5", margin: 0 }}>Sentinel</h1>
          <p style={{ fontSize: 13, color: "#52525b", marginTop: 4 }}>Security Monitoring Platform</p>
        </div>

        <Card style={{ padding: 28 }}>
          {/* Tab switcher */}
          <div style={{
            display: "flex", background: "#0d0e12",
            borderRadius: 8, padding: 3, marginBottom: 24,
          }}>
            {["login", "register"].map(tab => (
              <button key={tab} onClick={() => { setMode(tab); setError(""); }}
                style={{
                  flex: 1, padding: "8px 0", borderRadius: 6, border: "none",
                  background: mode === tab ? "#1e2028" : "transparent",
                  color: mode === tab ? "#f4f4f5" : "#52525b",
                  fontSize: 13, fontWeight: 500, cursor: "pointer",
                  transition: "all 0.15s", textTransform: "capitalize",
                }}>
                {tab === "login" ? "Sign In" : "Create Account"}
              </button>
            ))}
          </div>

          <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {mode === "register" && (
              <div style={{ position: "relative" }}>
                <div style={{ position: "absolute", left: 13, top: "50%", transform: "translateY(-50%)", color: "#3f3f46", width: 16, height: 16 }}>{Icon.user}</div>
                <input style={inputStyle} placeholder="Full name" value={name} onChange={e => setName(e.target.value)} />
              </div>
            )}
            <div style={{ position: "relative" }}>
              <div style={{ position: "absolute", left: 13, top: "50%", transform: "translateY(-50%)", color: "#3f3f46", width: 16, height: 16 }}>{Icon.mail}</div>
              <input style={inputStyle} type="email" placeholder="Email address" value={email} onChange={e => setEmail(e.target.value)} required />
            </div>
            <div style={{ position: "relative" }}>
              <div style={{ position: "absolute", left: 13, top: "50%", transform: "translateY(-50%)", color: "#3f3f46", width: 16, height: 16 }}>{Icon.lock}</div>
              <input style={inputStyle} type="password" placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} required />
            </div>

            {error && (
              <div style={{
                padding: "10px 14px", borderRadius: 8,
                background: "rgba(239,68,68,0.08)", border: "1px solid rgba(239,68,68,0.2)",
                color: "#ef4444", fontSize: 13,
              }}>
                {error}
              </div>
            )}

            <button type="submit" disabled={loading} style={{
              marginTop: 4, padding: "12px 0", borderRadius: 8, border: "none",
              background: loading ? "#312e81" : "linear-gradient(135deg, #6366f1, #4f46e5)",
              color: "white", fontSize: 14, fontWeight: 600, cursor: loading ? "not-allowed" : "pointer",
              transition: "opacity 0.15s",
            }}>
              {loading ? "Please wait..." : mode === "login" ? "Sign In" : "Create Account"}
            </button>
          </form>

          {/* Demo hint */}
          <p style={{ textAlign: "center", fontSize: 11, color: "#3f3f46", marginTop: 20, lineHeight: 1.6 }}>
            No account? Create one — it's stored locally.<br />
            Backend must be running on port 8000.
          </p>
        </Card>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════
// MAIN APP
// ═══════════════════════════════════════════════════════════════════
export default function App() {
  // ── Auth ─────────────────────────────────────────────────────────
  const [token, setToken] = useState(() => localStorage.getItem("sentinel_token"));
  const [userEmail, setUserEmail] = useState(() => localStorage.getItem("sentinel_email") || "");

  function handleLogin(tok, email) { setToken(tok); setUserEmail(email); }
  function handleLogout() {
    localStorage.removeItem("sentinel_token");
    localStorage.removeItem("sentinel_email");
    setToken(null); setUserEmail("");
  }

  if (!token) return <LoginPage onLogin={handleLogin} />;
  return <Dashboard token={token} userEmail={userEmail} onLogout={handleLogout} />;
}

// ═══════════════════════════════════════════════════════════════════
// DASHBOARD
// ═══════════════════════════════════════════════════════════════════
function Dashboard({ token, userEmail, onLogout }) {
  const [connected, setConnected] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [alertTotal, setAlertTotal] = useState(0);
  const [alertStatusFilter, setAlertStatusFilter] = useState("");
  const [alertSearchInput, setAlertSearchInput] = useState("");
  const [alertSearch, setAlertSearch] = useState("");
  const [page, setPage] = useState("overview");
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [updatingIncident, setUpdatingIncident] = useState(false);

  // Scanner state
  const [scannerTab, setScannerTab] = useState("url");
  const [scanUrl, setScanUrl] = useState("");
  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanFile, setScanFile] = useState(null);
  const [fileScanResult, setFileScanResult] = useState(null);
  const [fileScanning, setFileScanning] = useState(false);
  const [toastAlert, setToastAlert] = useState(null);
  const [monitoringTab, setMonitoringTab] = useState("overview"); // overview | processes | network
  const [liveProcesses, setLiveProcesses] = useState([]);
  const [liveNetwork, setLiveNetwork] = useState([]);
  const [loadingTelemetry, setLoadingTelemetry] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [notifPermission, setNotifPermission] = useState(() => {
    return typeof window !== "undefined" && "Notification" in window ? Notification.permission : "default";
  });

  const socketRef = useRef(null);

  // Sound alert using Web Audio API
  const playAlertChime = useCallback((isCritical) => {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.frequency.setValueAtTime(isCritical ? 880 : 587, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(isCritical ? 440 : 293, ctx.currentTime + 0.35);
      gain.gain.setValueAtTime(0.25, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.35);
      osc.start();
      osc.stop(ctx.currentTime + 0.35);
    } catch {}
  }, []);

  const requestNotifPermission = useCallback(async () => {
    if (typeof window !== "undefined" && "Notification" in window) {
      try {
        const perm = await Notification.requestPermission();
        setNotifPermission(perm);
        if (perm === "granted") {
          new Notification("🛡️ Sentinel Laptop Alerts Enabled", {
            body: "You will receive instant alerts for malicious files, URLs, processes & network anomalies.",
          });
        }
      } catch (err) {
        console.warn("Notification request error:", err);
      }
    }
  }, []);

  // ── Incident queries and lifecycle actions ────────────────────────
  const loadIncidents = useCallback(async () => {
    const params = new URLSearchParams({ limit: "100" });
    if (alertStatusFilter) params.set("status", alertStatusFilter);
    if (alertSearch.trim()) params.set("search", alertSearch.trim());

    try {
      const r = await apiFetch(`/incidents?${params.toString()}`);
      if (!r.ok) return;
      const data = await r.json();
      const items = Array.isArray(data) ? data : (data.items || []);
      setAlerts(items);
      setAlertTotal(Array.isArray(data) ? items.length : (data.total ?? items.length));
    } catch (err) {
      console.warn("[Sentinel] Could not load incidents:", err);
    }
  }, [alertStatusFilter, alertSearch]);

  // Debounce the search box so typing does not fire a request per keystroke.
  useEffect(() => {
    const timer = setTimeout(() => setAlertSearch(alertSearchInput), 300);
    return () => clearTimeout(timer);
  }, [alertSearchInput]);

  useEffect(() => { loadIncidents(); }, [loadIncidents]);

  // Server-side counts of ACTIVE incidents. The status banner must not count
  // resolved / false-positive incidents, and must not depend on which page or
  // filter the list below happens to show.
  const [summary, setSummary] = useState(null);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const r = await apiFetch("/incidents/stats/summary");
        if (!r.ok) return;
        const data = await r.json();
        if (!cancelled) setSummary(data);
      } catch { /* banner falls back to the loaded list */ }
    })();
    return () => { cancelled = true; };
  }, [alerts]);

  const updateIncident = useCallback(async (id, changes) => {
    setUpdatingIncident(true);
    try {
      const r = await apiFetch(`/incidents/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(changes),
      });
      if (!r.ok) {
        const err = await r.json().catch(() => ({}));
        console.warn("[Sentinel] Incident update rejected:", err.detail || r.status);
        return null;
      }
      const updated = await r.json();
      setAlerts(prev => prev.map(a => (a.id === updated.id ? updated : a)));
      setSelectedAlert(prev => (prev && prev.id === updated.id ? updated : prev));
      return updated;
    } catch (err) {
      console.warn("[Sentinel] Incident update failed:", err);
      return null;
    } finally {
      setUpdatingIncident(false);
    }
  }, []);

  const exportIncidents = useCallback(async () => {
    const params = new URLSearchParams();
    if (alertStatusFilter) params.set("status", alertStatusFilter);
    if (alertSearch.trim()) params.set("search", alertSearch.trim());

    const r = await apiFetch(`/incidents/export.csv?${params.toString()}`);
    if (!r.ok) return;

    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sentinel-incidents-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }, [alertStatusFilter, alertSearch]);

  // ── Load incidents + connect Socket.IO ───────────────────────────
  useEffect(() => {
    let mounted = true;

    // Auto-request notifications if default
    if (typeof window !== "undefined" && "Notification" in window && Notification.permission === "default") {
      Notification.requestPermission().then(p => mounted && setNotifPermission(p)).catch(() => {});
    }

    // No custom path needed — socketio.ASGIApp wraps FastAPI and handles /socket.io
    const socket = io(BACKEND_URL, { auth: { token } });
    socketRef.current = socket;
    socket.on("connect", () => {
      console.log("[Sentinel] Socket.IO connected successfully to backend");
      setConnected(true);
    });
    socket.on("disconnect", () => {
      console.log("[Sentinel] Socket.IO disconnected");
      setConnected(false);
    });
    socket.on("connect_error", (err) => {
      console.warn("[Sentinel] Socket.IO connection rejected:", err?.message || err);
      setConnected(false);
    });

    socket.on("new_alert", alert => {
      console.log("[Sentinel] Received live alert:", alert);
      setAlerts(prev => [alert, ...prev.filter(a => a.id !== alert.id)].slice(0, 100));

      // Every incident is stored and listed, but only high/critical ones
      // interrupt the user with sound and pop-ups.
      const isCritical = alert.risk_level === "critical" || alert.risk_level === "high";
      // A repeat detection of an existing incident only updates its counter.
      if (!isCritical || (alert.evidence?.occurrences ?? 1) > 1) return;

      // 1. Play audio chime on laptop
      playAlertChime(isCritical);

      // 2. Trigger native Windows laptop notification toast
      if (typeof window !== "undefined" && "Notification" in window && Notification.permission === "granted") {
        try {
          new Notification(`🛡️ Sentinel Alert: ${alert.risk_level?.toUpperCase() || "THREAT"}`, {
            body: `${(alert.incident_type || "Threat").replace(/_/g, " ").toUpperCase()}: ${alert.target}\nScore: ${alert.risk_score}/100\n${alert.reasoning || ""}`,
            tag: alert.id || String(Date.now()),
            requireInteraction: isCritical,
          });
        } catch (e) {
          console.warn("Desktop notification error:", e);
        }
      }

      // 3. Show prominent on-screen floating toast
      setToastAlert(alert);
    });

    // Lifecycle changes (status, assignment, notes) are pushed separately so
    // they do not trigger a desktop notification or alert chime.
    socket.on("incident_updated", updated => {
      setAlerts(prev => prev.map(a => (a.id === updated.id ? updated : a)));
      setSelectedAlert(prev => (prev && prev.id === updated.id ? updated : prev));
    });

    return () => { mounted = false; socket.disconnect(); };
  }, [playAlertChime, token]);

  // Auto-dismiss in-app toast after 8 seconds
  useEffect(() => {
    if (!toastAlert) return;
    const timer = setTimeout(() => setToastAlert(null), 8000);
    return () => clearTimeout(timer);
  }, [toastAlert]);

  // Telemetry fetcher for Process & Network monitoring
  const fetchTelemetry = useCallback(async () => {
    setLoadingTelemetry(true);
    try {
      const [pRes, nRes] = await Promise.all([
        apiFetch("/monitor/processes"),
        apiFetch("/monitor/network"),
      ]);
      if (pRes.ok) {
        const pData = await pRes.json();
        setLiveProcesses(pData.processes || []);
      }
      if (nRes.ok) {
        const nData = await nRes.json();
        setLiveNetwork(nData.connections || []);
      }
    } catch (e) {
      console.warn("Telemetry fetch error:", e);
    } finally {
      setLoadingTelemetry(false);
    }
  }, []);

  useEffect(() => {
    if (page === "monitoring") {
      fetchTelemetry();
    }
  }, [page, fetchTelemetry]);

  async function handleSimulate(threatType) {
    setSimulating(true);
    try {
      const res = await apiFetch("/monitor/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ threat_type: threatType }),
      });
      if (res.ok) {
        const data = await res.json();
        console.log("Simulated threat:", data);
      }
    } catch (e) {
      console.warn("Simulation error:", e);
    } finally {
      setSimulating(false);
    }
  }

  // ── Stats ─────────────────────────────────────────────────────────
  const stats = useMemo(() => {
    const isActive = a => (a.status || "open") === "open" || a.status === "acknowledged";
    // Prefer the server's active-incident counts; fall back to the loaded list.
    const critical = summary ? summary.active_by_level.critical
      : alerts.filter(a => isActive(a) && a.risk_level === "critical").length;
    const high = summary ? summary.active_by_level.high
      : alerts.filter(a => isActive(a) && a.risk_level === "high").length;
    const urls     = alerts.filter(a => (a.incident_type||"").includes("url") || (a.incident_type||"").includes("phishing")).length;
    const files    = alerts.filter(a => (a.incident_type||"").includes("file")).length;
    const processes= alerts.filter(a => (a.incident_type||"").includes("process")).length;
    return { critical, high, urls, files, processes, total: alerts.length };
  }, [alerts, summary]);

  // ── Security status ───────────────────────────────────────────────
  const secStatus = stats.critical > 0
    ? { label: "Threat Detected", color: "#ef4444", bg: "rgba(239,68,68,0.06)", border: "rgba(239,68,68,0.15)", dot: "#ef4444" }
    : stats.high > 0
    ? { label: "Attention Required", color: "#f97316", bg: "rgba(249,115,22,0.06)", border: "rgba(249,115,22,0.15)", dot: "#f97316" }
    : { label: "System Protected", color: "#34d399", bg: "rgba(52,211,153,0.06)", border: "rgba(52,211,153,0.15)", dot: "#34d399" };

  // ── URL scan ──────────────────────────────────────────────────────
  async function handleUrlScan(e) {
    e.preventDefault();
    if (!scanUrl.trim()) return;
    setScanning(true); setScanResult(null);
    try {
      const r = await apiFetch("/scan/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: scanUrl.trim() }),
      });
      setScanResult(await r.json());
    } catch { setScanResult({ error: "Cannot reach backend on port 8000." }); }
    finally { setScanning(false); }
  }

  // ── File scan ─────────────────────────────────────────────────────
  async function handleFileScan(e) {
    e.preventDefault();
    if (!scanFile) return;
    setFileScanning(true); setFileScanResult(null);
    const fd = new FormData();
    fd.append("file", scanFile);
    try {
      const r = await apiFetch("/scan/file", { method: "POST", body: fd });
      setFileScanResult(await r.json());
    } catch { setFileScanResult({ error: "Cannot reach backend on port 8000." }); }
    finally { setFileScanning(false); }
  }

  // ─────────────────────────────────────────────────────────────────
  const styles = {
    root: {
      minHeight: "100vh", background: "#0a0b0f",
      fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, sans-serif",
      color: "#f4f4f5", display: "flex",
    },
    sidebar: {
      width: 220, flexShrink: 0, background: "#0d0e12",
      borderRight: "1px solid #1a1b1f",
      display: "flex", flexDirection: "column",
      position: "fixed", top: 0, bottom: 0, left: 0, zIndex: 20,
    },
    main: { marginLeft: 220, flex: 1, display: "flex", flexDirection: "column", minHeight: "100vh" },
    header: {
      height: 56, background: "#0d0e12", borderBottom: "1px solid #1a1b1f",
      display: "flex", alignItems: "center", justifyContent: "space-between",
      padding: "0 28px", position: "sticky", top: 0, zIndex: 10,
    },
    content: { padding: "28px 32px", maxWidth: 1200, width: "100%", margin: "0 auto" },
    navBtn: (active) => ({
      display: "flex", alignItems: "center", gap: 10,
      width: "100%", padding: "10px 14px", borderRadius: 8, border: "none",
      background: active ? "#1a1b22" : "transparent",
      color: active ? "#f4f4f5" : "#52525b",
      fontSize: 13, fontWeight: 500, cursor: "pointer",
      textAlign: "left", transition: "all 0.15s",
    }),
    input: {
      width: "100%", padding: "11px 14px", background: "#0d0e12",
      border: "1px solid #1e2028", borderRadius: 8,
      color: "#f4f4f5", fontSize: 14, outline: "none", boxSizing: "border-box",
    },
    btn: (variant = "primary") => ({
      padding: "11px 20px", borderRadius: 8, border: "none", cursor: "pointer",
      fontSize: 13, fontWeight: 600, transition: "opacity 0.15s",
      ...(variant === "primary"
        ? { background: "linear-gradient(135deg, #6366f1, #4f46e5)", color: "white" }
        : { background: "#1a1b22", color: "#a1a1aa" }),
    }),
  };

  const navItems = [
    { id: "overview",   label: "Overview",    icon: Icon.activity },
    { id: "threats",    label: "Threats",     icon: Icon.alert },
    { id: "scanner",    label: "Scanner",     icon: Icon.scan },
    { id: "monitoring", label: "Monitoring",  icon: Icon.eye },
  ];

  return (
    <div style={styles.root}>
      {/* ── Sidebar ──────────────────────────────────────────────── */}
      <aside style={styles.sidebar}>
        {/* Logo */}
        <div style={{ padding: "20px 18px 16px", borderBottom: "1px solid #1a1b1f" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <div style={{
              width: 34, height: 34, borderRadius: 9,
              background: "linear-gradient(135deg, #6366f1, #4f46e5)",
              display: "flex", alignItems: "center", justifyContent: "center",
              color: "white", flexShrink: 0,
            }}>
              <div style={{ width: 18, height: 18 }}>{Icon.shield}</div>
            </div>
            <div>
              <div style={{ fontSize: 14, fontWeight: 700, color: "#f4f4f5", letterSpacing: "0.02em" }}>SENTINEL</div>
              <div style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.08em" }}>Security Center</div>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav style={{ padding: "12px 10px", flex: 1 }}>
          <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", padding: "4px 6px 8px", margin: 0 }}>Navigation</p>
          {navItems.map(item => (
            <button key={item.id} onClick={() => setPage(item.id)} style={styles.navBtn(page === item.id)}>
              <div style={{ width: 16, height: 16, flexShrink: 0 }}>{item.icon}</div>
              {item.label}
              {item.id === "threats" && stats.critical > 0 && (
                <span style={{
                  marginLeft: "auto", background: "#ef4444", color: "white",
                  fontSize: 10, fontWeight: 700, borderRadius: 10, padding: "1px 6px",
                }}>{stats.critical}</span>
              )}
            </button>
          ))}
        </nav>

        {/* User + connection */}
        <div style={{ padding: "12px 10px", borderTop: "1px solid #1a1b1f" }}>
          <div style={{
            background: "#111318", borderRadius: 8, padding: "10px 12px",
            display: "flex", alignItems: "center", gap: 10, marginBottom: 10,
          }}>
            <div style={{
              width: 28, height: 28, borderRadius: 8,
              background: "#1e2028", display: "flex", alignItems: "center", justifyContent: "center",
              color: "#6366f1", flexShrink: 0,
            }}>
              <div style={{ width: 14, height: 14 }}>{Icon.user}</div>
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{userEmail}</p>
              <p style={{ fontSize: 10, color: "#3f3f46", margin: 0 }}>Analyst</p>
            </div>
          </div>

          {/* Connection indicator */}
          <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 6px" }}>
            <span style={{
              width: 7, height: 7, borderRadius: "50%",
              background: connected ? "#34d399" : "#ef4444",
              flexShrink: 0,
            }} />
            <span style={{ fontSize: 11, color: "#52525b" }}>
              {connected ? "Backend connected" : "Backend offline"}
            </span>
          </div>

          <button onClick={onLogout} style={{
            ...styles.navBtn(false), marginTop: 4, color: "#52525b",
          }}>
            <div style={{ width: 16, height: 16 }}>{Icon.logout}</div>
            Sign out
          </button>
        </div>
      </aside>

      {/* ── Main content ─────────────────────────────────────────── */}
      <main style={styles.main}>
        {/* Header */}
        <header style={styles.header}>
          <div>
            <h1 style={{ fontSize: 14, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>
              {{ overview: "Security Overview", threats: "Threat Intelligence", scanner: "Security Scanner", monitoring: "System Monitoring" }[page]}
            </h1>
            <p style={{ fontSize: 11, color: "#3f3f46", margin: 0, marginTop: 1 }}>Sentinel — {new Date().toLocaleDateString("en-IN", { dateStyle: "long" })}</p>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            {/* Desktop Notification Prompt */}
            {notifPermission !== "granted" ? (
              <button onClick={requestNotifPermission}
                style={{
                  display: "flex", alignItems: "center", gap: 6,
                  padding: "5px 10px", borderRadius: 6,
                  background: "rgba(99,102,241,0.12)", border: "1px solid rgba(99,102,241,0.3)",
                  color: "#818cf8", fontSize: 11, fontWeight: 500, cursor: "pointer",
                }}>
                🔔 Enable Laptop Screen Alerts
              </button>
            ) : (
              <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11, color: "#34d399" }}>
                <span>🔔</span> Laptop Alerts On
              </div>
            )}

            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span style={{
                width: 7, height: 7, borderRadius: "50%",
                background: connected ? "#34d399" : "#ef4444",
              }} />
              <span style={{ fontSize: 12, color: connected ? "#a1a1aa" : "#ef4444" }}>
                {connected ? "Live Socket" : "Socket Offline"}
              </span>
            </div>
          </div>
        </header>

        {/* ── ON-SCREEN FLOATING LAPTOP ALERT TOAST ────────────────────────── */}
        {toastAlert && (
          <div style={{
            position: "fixed", top: 68, right: 28, zIndex: 9999,
            width: 380, maxWidth: "calc(100vw - 56px)",
            background: "#181a20", border: `1px solid ${toastAlert.risk_level === "critical" ? "#ef4444" : "#f97316"}`,
            borderRadius: 12, padding: "16px 18px",
            boxShadow: "0 10px 25px -5px rgba(0,0,0,0.6), 0 0 15px rgba(239,68,68,0.2)",
            animation: "slideIn 0.25s ease-out",
          }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 6 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 16 }}>🚨</span>
                <span style={{ fontSize: 12, fontWeight: 700, color: "#f4f4f5", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                  {(toastAlert.incident_type || "Threat").replace(/_/g, " ")}
                </span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <RiskBadge level={toastAlert.risk_level} />
                <button onClick={() => setToastAlert(null)}
                  style={{ background: "none", border: "none", color: "#71717a", cursor: "pointer", padding: 2, fontSize: 14 }}>
                  ✕
                </button>
              </div>
            </div>
            <p style={{ fontSize: 12, color: "#d4d4d8", fontWeight: 500, margin: "6px 0 4px", wordBreak: "break-all" }}>
              {toastAlert.target || "Unknown target"}
            </p>
            {toastAlert.reasoning && (
              <p style={{ fontSize: 11, color: "#a1a1aa", margin: 0, lineHeight: 1.5 }}>
                {toastAlert.reasoning}
              </p>
            )}
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 10, paddingTop: 8, borderTop: "1px solid #27272a" }}>
              <span style={{ fontSize: 10, color: "#71717a" }}>Risk Score: {toastAlert.risk_score}/100</span>
              <button onClick={() => { setSelectedAlert(toastAlert); setToastAlert(null); }}
                style={{ background: "none", border: "none", color: "#818cf8", fontSize: 11, fontWeight: 600, cursor: "pointer", padding: 0 }}>
                View Analysis Details →
              </button>
            </div>
          </div>
        )}

        {/* Page content */}
        <div style={styles.content}>

          {/* ══ OVERVIEW ══════════════════════════════════════════ */}
          {page === "overview" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>

              {/* Security status banner */}
              <div style={{
                borderRadius: 12, padding: "18px 22px",
                background: secStatus.bg, border: `1px solid ${secStatus.border}`,
                display: "flex", alignItems: "center", gap: 14,
              }}>
                <div style={{
                  width: 36, height: 36, borderRadius: 10,
                  background: `${secStatus.dot}18`, border: `1px solid ${secStatus.border}`,
                  display: "flex", alignItems: "center", justifyContent: "center",
                  color: secStatus.color, flexShrink: 0,
                }}>
                  <div style={{ width: 18, height: 18 }}>{Icon.shield}</div>
                </div>
                <div>
                  <p style={{ fontSize: 10, color: "#52525b", textTransform: "uppercase", letterSpacing: "0.1em", margin: 0 }}>Security Status</p>
                  <p style={{ fontSize: 18, fontWeight: 700, color: secStatus.color, margin: "3px 0 0" }}>{secStatus.label}</p>
                  <p style={{ fontSize: 12, color: "#52525b", margin: "2px 0 0" }}>
                    {stats.critical > 0 ? `${stats.critical} critical threat${stats.critical > 1 ? "s" : ""} need${stats.critical > 1 ? "" : "s"} your attention. Open an incident below to see what to do.`
                     : stats.high > 0 ? `${stats.high} high-risk threat${stats.high > 1 ? "s" : ""} to review. Open one below to see what to do.`
                     : "No unresolved high-risk threats. Sentinel is watching."}
                  </p>
                </div>
              </div>

              {/* Stat cards */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14 }}>
                <StatCard icon={Icon.alert}    label="Total Events"    value={stats.total}    sub={`${stats.critical} critical · ${stats.high} high`} accent="#6366f1" />
                <StatCard icon={Icon.globe}    label="URL Events"      value={stats.urls}     sub="Phishing & URL threats"     accent="#0ea5e9" />
                <StatCard icon={Icon.file}     label="File Events"     value={stats.files}    sub="Malicious file detections"  accent="#f59e0b" />
                <StatCard icon={Icon.cpu}      label="Process Events"  value={stats.processes} sub="Suspicious processes"      accent="#8b5cf6" />
              </div>

              {/* Events + Monitoring side by side */}
              <div style={{ display: "grid", gridTemplateColumns: "1fr 300px", gap: 16 }}>

                {/* Recent events */}
                <Card>
                  <div style={{ padding: "16px 20px", borderBottom: "1px solid #1a1b1f", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>Recent Security Events</p>
                      <p style={{ fontSize: 11, color: "#3f3f46", margin: "2px 0 0" }}>Latest activity detected by Sentinel</p>
                    </div>
                    <button onClick={() => setPage("threats")} style={{ fontSize: 11, color: "#6366f1", background: "none", border: "none", cursor: "pointer", padding: 0 }}>
                      View all →
                    </button>
                  </div>
                  {alerts.length === 0 ? (
                    <div style={{ padding: 48, textAlign: "center" }}>
                      <div style={{ width: 36, height: 36, color: "#27272a", margin: "0 auto 12px" }}>{Icon.shield}</div>
                      <p style={{ fontSize: 13, color: "#3f3f46", margin: 0 }}>No security events recorded</p>
                    </div>
                  ) : (
                    alerts.slice(0, 7).map((a, i) => (
                      <button key={a.id || i} onClick={() => setSelectedAlert(a)}
                        style={{
                          width: "100%", display: "flex", alignItems: "center", gap: 14,
                          padding: "13px 20px", borderBottom: i < 6 ? "1px solid #111318" : "none",
                          background: "none", border: "none", cursor: "pointer",
                          textAlign: "left", transition: "background 0.1s",
                        }}
                        onMouseEnter={e => e.currentTarget.style.background = "#111318"}
                        onMouseLeave={e => e.currentTarget.style.background = "none"}
                      >
                        <div style={{
                          width: 34, height: 34, borderRadius: 8, flexShrink: 0,
                          background: "#111318", display: "flex", alignItems: "center", justifyContent: "center",
                          color: "#3f3f46",
                        }}>
                          <div style={{ width: 16, height: 16 }}>{incidentIcon(a.incident_type)}</div>
                        </div>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <p style={{ fontSize: 12, color: "#d4d4d8", margin: 0, fontWeight: 500 }}>
                            {(a.incident_type || "event").replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase())}
                          </p>
                          <p style={{ fontSize: 11, color: "#3f3f46", margin: "2px 0 0", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: 260 }}>
                            {a.target || "Unknown target"}
                          </p>
                        </div>
                        <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 4 }}>
                          <RiskBadge level={a.risk_level} />
                          <span style={{ fontSize: 10, color: "#3f3f46" }}>{formatTime(a.created_at)}</span>
                        </div>
                      </button>
                    ))
                  )}
                </Card>

                {/* Monitor status panel */}
                <Card style={{ alignSelf: "start" }}>
                  <div style={{ padding: "16px 18px", borderBottom: "1px solid #1a1b1f" }}>
                    <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>Monitor Status</p>
                    <p style={{ fontSize: 11, color: "#3f3f46", margin: "2px 0 0" }}>Enabled in agent config — not a live heartbeat</p>
                  </div>
                  <div style={{ padding: "8px 0" }}>
                    {[
                      { label: "Network Monitor",  key: "network", icon: Icon.wifi   },
                      { label: "Process Monitor",  key: "process", icon: Icon.cpu    },
                      { label: "File Monitor",     key: "file",    icon: Icon.file   },
                      { label: "URL Monitor",      key: "url",     icon: Icon.globe  },
                    ].map(m => (
                      <div key={m.key} style={{
                        display: "flex", alignItems: "center", justifyContent: "space-between",
                        padding: "11px 18px", borderBottom: "1px solid #0d0e12",
                      }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                          <div style={{ width: 14, height: 14, color: "#3f3f46" }}>{m.icon}</div>
                          <span style={{ fontSize: 12, color: "#a1a1aa" }}>{m.label}</span>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                          <span style={{ width: 6, height: 6, borderRadius: "50%", background: MONITOR_STATUS[m.key] ? "#34d399" : "#ef4444" }} />
                          <span style={{ fontSize: 11, color: MONITOR_STATUS[m.key] ? "#34d399" : "#ef4444" }}>
                            {MONITOR_STATUS[m.key] ? "Enabled" : "Off"}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </Card>

              </div>

              {/* Quick URL scan */}
              <Card style={{ padding: "18px 22px" }}>
                <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: "0 0 4px" }}>Quick URL Check</p>
                <p style={{ fontSize: 11, color: "#3f3f46", margin: "0 0 14px" }}>Instantly analyze a URL for phishing and malicious indicators.</p>
                <form onSubmit={handleUrlScan} style={{ display: "flex", gap: 10 }}>
                  <input value={scanUrl} onChange={e => setScanUrl(e.target.value)}
                    placeholder="https://example.com" style={{ ...styles.input, flex: 1 }} />
                  <button type="submit" disabled={scanning} style={styles.btn("primary")}>
                    {scanning ? "Scanning…" : "Scan URL"}
                  </button>
                </form>
                {scanResult && !scanResult.error && (
                  <div style={{ marginTop: 14, padding: "14px 16px", background: "#111318", borderRadius: 8, border: "1px solid #1a1b1f" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <div>
                        <span style={{ fontSize: 26, fontWeight: 700, color: "#f4f4f5" }}>{scanResult.risk_score ?? "—"}</span>
                        <span style={{ fontSize: 12, color: "#52525b" }}> / 100</span>
                      </div>
                      <RiskBadge level={scanResult.risk_level} />
                    </div>
                    {scanResult.reasoning && <p style={{ fontSize: 12, color: "#71717a", marginTop: 10, lineHeight: 1.6 }}>{scanResult.reasoning}</p>}
                  </div>
                )}
              </Card>

            </div>
          )}

          {/* ══ THREATS ═══════════════════════════════════════════ */}
          {page === "threats" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", gap: 12, flexWrap: "wrap" }}>
                <div>
                  <h2 style={{ fontSize: 18, fontWeight: 700, color: "#f4f4f5", margin: "0 0 4px" }}>Threat Intelligence</h2>
                  <p style={{ fontSize: 13, color: "#52525b", margin: 0 }}>
                    All incidents visible to this account{alertTotal ? ` · ${alertTotal} total` : ""}
                  </p>
                </div>
                <button onClick={exportIncidents} style={{ ...styles.btn("ghost"), padding: "8px 14px" }}>
                  Export CSV
                </button>
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <input
                  value={alertSearchInput}
                  onChange={e => setAlertSearchInput(e.target.value)}
                  placeholder="Search target, reasoning, or assignee…"
                  style={{ ...styles.input, flex: 1, minWidth: 240, padding: "9px 12px", fontSize: 13 }}
                />
                <select
                  value={alertStatusFilter}
                  onChange={e => setAlertStatusFilter(e.target.value)}
                  style={{ ...styles.input, width: 180, padding: "9px 12px", fontSize: 13 }}
                >
                  <option value="">All statuses</option>
                  <option value="open">Open</option>
                  <option value="acknowledged">Acknowledged</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False positive</option>
                </select>
              </div>

              <Card>
                {/* Table header */}
                <div style={{
                  display: "grid",
                  gridTemplateColumns: "34px 1fr 160px 90px 90px 130px",
                  gap: 12, padding: "10px 20px",
                  borderBottom: "1px solid #1a1b1f",
                }}>
                  {["", "Target / Incident", "Type", "Score", "Risk", "Time"].map((h, i) => (
                    <span key={i} style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 600 }}>{h}</span>
                  ))}
                </div>

                {alerts.length === 0 ? (
                  <div style={{ padding: 48, textAlign: "center" }}>
                    <p style={{ fontSize: 13, color: "#3f3f46" }}>
                      {alertStatusFilter || alertSearch
                        ? "No incidents match the current filters."
                        : "No threats detected yet. Try scanning a URL or file."}
                    </p>
                  </div>
                ) : alerts.map((a, i) => (
                  <button key={a.id || i} onClick={() => setSelectedAlert(a)}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "34px 1fr 160px 90px 90px 130px",
                      gap: 12, padding: "12px 20px",
                      width: "100%", borderBottom: i < alerts.length - 1 ? "1px solid #111318" : "none",
                      background: "none", border: "none", cursor: "pointer", textAlign: "left", alignItems: "center",
                      transition: "background 0.1s",
                    }}
                    onMouseEnter={e => e.currentTarget.style.background = "#111318"}
                    onMouseLeave={e => e.currentTarget.style.background = "none"}
                  >
                    <div style={{ width: 34, height: 34, borderRadius: 8, background: "#111318", display: "flex", alignItems: "center", justifyContent: "center", color: "#3f3f46" }}>
                      <div style={{ width: 15, height: 15 }}>{incidentIcon(a.incident_type)}</div>
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <p style={{ fontSize: 12, color: "#d4d4d8", margin: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontWeight: 500 }}>
                        {a.target || "Unknown"}
                      </p>
                      <div style={{ marginTop: 4 }}>
                        <StatusBadge status={a.status} />
                      </div>
                    </div>
                    <span style={{ fontSize: 11, color: "#71717a" }}>
                      {(a.incident_type || "—").replace(/_/g, " ")}
                    </span>
                    <span style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5" }}>{a.risk_score ?? "—"}</span>
                    <RiskBadge level={a.risk_level} />
                    <span style={{ fontSize: 11, color: "#3f3f46" }}>{formatTime(a.created_at)}</span>
                  </button>
                ))}
              </Card>
            </div>
          )}

          {/* ══ SCANNER ═══════════════════════════════════════════ */}
          {page === "scanner" && (
            <div style={{ maxWidth: 680, display: "flex", flexDirection: "column", gap: 16 }}>
              <div>
                <h2 style={{ fontSize: 18, fontWeight: 700, color: "#f4f4f5", margin: "0 0 4px" }}>Security Scanner</h2>
                <p style={{ fontSize: 13, color: "#52525b", margin: 0 }}>Analyze URLs and files for malicious indicators</p>
              </div>

              {/* Tab switcher */}
              <div style={{ display: "flex", background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 10, padding: 4, gap: 4 }}>
                {[
                  { id: "url",  label: "URL Scanner",  icon: Icon.globe },
                  { id: "file", label: "File Scanner", icon: Icon.file  },
                ].map(tab => (
                  <button key={tab.id} onClick={() => { setScannerTab(tab.id); setScanResult(null); setFileScanResult(null); }}
                    style={{
                      flex: 1, padding: "9px 0", borderRadius: 7, border: "none",
                      background: scannerTab === tab.id ? "#1a1b22" : "transparent",
                      color: scannerTab === tab.id ? "#f4f4f5" : "#52525b",
                      fontSize: 13, fontWeight: 500, cursor: "pointer",
                      display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                    }}>
                    <div style={{ width: 15, height: 15 }}>{tab.icon}</div>
                    {tab.label}
                  </button>
                ))}
              </div>

              {/* URL scanner */}
              {scannerTab === "url" && (
                <>
                  <Card style={{ padding: 22 }}>
                    <label style={{ fontSize: 11, color: "#52525b", display: "block", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.08em" }}>URL to analyze</label>
                    <form onSubmit={handleUrlScan} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <input value={scanUrl} onChange={e => setScanUrl(e.target.value)}
                        placeholder="https://example.com" style={styles.input} />
                      <button type="submit" disabled={scanning} style={{ ...styles.btn("primary"), padding: "12px 0", opacity: scanning ? 0.7 : 1 }}>
                        {scanning ? "Analyzing URL…" : "Analyze URL"}
                      </button>
                    </form>
                  </Card>

                  {scanResult && (
                    <Card style={{ padding: 22 }}>
                      {scanResult.error
                        ? <p style={{ fontSize: 13, color: "#ef4444" }}>{scanResult.error}</p>
                        : (
                          <>
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 16 }}>
                              <div>
                                <p style={{ fontSize: 10, color: "#52525b", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>Analysis Result</p>
                                <p style={{ fontSize: 12, color: "#71717a", margin: 0, wordBreak: "break-all" }}>{scanUrl}</p>
                              </div>
                              <RiskBadge level={scanResult.risk_level} />
                            </div>
                            <div style={{ marginBottom: 16 }}>
                              <span style={{ fontSize: 36, fontWeight: 700, color: "#f4f4f5" }}>{scanResult.risk_score ?? "—"}</span>
                              <span style={{ fontSize: 14, color: "#52525b" }}> / 100</span>
                            </div>
                            {scanResult.reasoning && (
                              <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 6px" }}>Detection Reasoning</p>
                                <p style={{ fontSize: 12, color: "#71717a", margin: 0, lineHeight: 1.7 }}>{scanResult.reasoning}</p>
                              </div>
                            )}
                            {scanResult.ai_report && (
                              <div style={{ background: "#0d0e12", border: "1px solid rgba(99,102,241,0.2)", borderRadius: 8, padding: "12px 14px", marginTop: 12 }}>
                                <p style={{ fontSize: 10, color: "#6366f1", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 8px" }}>AI Incident Report</p>
                                <p style={{ fontSize: 12, color: "#71717a", margin: 0, lineHeight: 1.8, whiteSpace: "pre-wrap" }}>{scanResult.ai_report}</p>
                              </div>
                            )}
                          </>
                        )
                      }
                    </Card>
                  )}
                </>
              )}

              {/* File scanner */}
              {scannerTab === "file" && (
                <>
                  <Card style={{ padding: 22 }}>
                    <label style={{ fontSize: 11, color: "#52525b", display: "block", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.08em" }}>
                      File to analyze — static analysis only, never executed
                    </label>
                    <form onSubmit={handleFileScan} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <label style={{
                        display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
                        padding: "28px 20px", border: "2px dashed #1e2028", borderRadius: 8,
                        cursor: "pointer", background: "#0d0e12", gap: 8, transition: "border-color 0.15s",
                      }}>
                        <div style={{ width: 24, height: 24, color: "#3f3f46" }}>{Icon.upload}</div>
                        <p style={{ fontSize: 13, color: "#52525b", margin: 0 }}>
                          {scanFile ? scanFile.name : "Click to choose a file"}
                        </p>
                        {scanFile && <p style={{ fontSize: 11, color: "#3f3f46", margin: 0 }}>{(scanFile.size / 1024).toFixed(1)} KB</p>}
                        <input type="file" style={{ display: "none" }} onChange={e => setScanFile(e.target.files[0])} />
                      </label>
                      <button type="submit" disabled={fileScanning || !scanFile}
                        style={{ ...styles.btn("primary"), padding: "12px 0", opacity: (fileScanning || !scanFile) ? 0.5 : 1 }}>
                        {fileScanning ? "Scanning File…" : "Scan File"}
                      </button>
                    </form>
                  </Card>

                  {fileScanResult && (
                    <Card style={{ padding: 22 }}>
                      {fileScanResult.error
                        ? <p style={{ fontSize: 13, color: "#ef4444" }}>{fileScanResult.error}</p>
                        : (
                          <>
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 16 }}>
                              <div>
                                <p style={{ fontSize: 10, color: "#52525b", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>File Scan Result</p>
                                <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0 }}>{fileScanResult.filename}</p>
                              </div>
                              <RiskBadge level={fileScanResult.risk_level} />
                            </div>
                            <div style={{ marginBottom: 16 }}>
                              <span style={{ fontSize: 36, fontWeight: 700, color: "#f4f4f5" }}>{fileScanResult.risk_score ?? "—"}</span>
                              <span style={{ fontSize: 14, color: "#52525b" }}> / 100</span>
                            </div>

                            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginBottom: 14 }}>
                              <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>Entropy</p>
                                <p style={{ fontSize: 16, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>{fileScanResult.entropy} <span style={{ fontSize: 11, color: "#52525b" }}>/ 8.0</span></p>
                              </div>
                              <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>File Type</p>
                                <p style={{ fontSize: 12, fontWeight: 500, color: "#a1a1aa", margin: 0 }}>
                                  {fileScanResult.advanced_analysis?.file_signature?.type || "Unknown"}
                                </p>
                              </div>
                            </div>

                            <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "10px 14px", marginBottom: 10 }}>
                              <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>SHA-256</p>
                              <p style={{ fontSize: 10, color: "#52525b", margin: 0, wordBreak: "break-all", fontFamily: "monospace" }}>{fileScanResult.sha256}</p>
                            </div>

                            {fileScanResult.advanced_analysis?.yara?.matches?.length > 0 && (
                              <div style={{ background: "rgba(249,115,22,0.05)", border: "1px solid rgba(249,115,22,0.2)", borderRadius: 8, padding: "10px 14px", marginBottom: 10 }}>
                                <p style={{ fontSize: 10, color: "#f97316", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 8px" }}>YARA Matches</p>
                                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                                  {fileScanResult.advanced_analysis.yara.matches.map((m, i) => (
                                    <span key={i} style={{ fontSize: 11, color: "#f97316", background: "rgba(249,115,22,0.1)", border: "1px solid rgba(249,115,22,0.2)", borderRadius: 5, padding: "2px 8px" }}>{m}</span>
                                  ))}
                                </div>
                              </div>
                            )}

                            {fileScanResult.reasoning && (
                              <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px", marginBottom: 10 }}>
                                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 6px" }}>Detection Reasoning</p>
                                <p style={{ fontSize: 12, color: "#71717a", margin: 0, lineHeight: 1.7 }}>{fileScanResult.reasoning}</p>
                              </div>
                            )}

                            {fileScanResult.ai_report && (
                              <div style={{ background: "#0d0e12", border: "1px solid rgba(99,102,241,0.2)", borderRadius: 8, padding: "12px 14px" }}>
                                <p style={{ fontSize: 10, color: "#6366f1", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 8px" }}>AI Incident Report</p>
                                <p style={{ fontSize: 12, color: "#71717a", margin: 0, lineHeight: 1.8, whiteSpace: "pre-wrap" }}>{fileScanResult.ai_report}</p>
                              </div>
                            )}
                          </>
                        )
                      }
                    </Card>
                  )}
                </>
              )}
            </div>
          )}

          {/* ══ MONITORING ════════════════════════════════════════ */}
          {page === "monitoring" && (
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end" }}>
                <div>
                  <h2 style={{ fontSize: 18, fontWeight: 700, color: "#f4f4f5", margin: "0 0 4px" }}>System Monitoring & Telemetry</h2>
                  <p style={{ fontSize: 13, color: "#52525b", margin: 0 }}>Live telemetry from running processes, network connections, and system sensors</p>
                </div>
                <button onClick={fetchTelemetry} disabled={loadingTelemetry}
                  style={{
                    display: "flex", alignItems: "center", gap: 6,
                    padding: "7px 14px", borderRadius: 8, border: "1px solid #27272a",
                    background: "#181a20", color: "#d4d4d8", fontSize: 12, fontWeight: 500, cursor: "pointer",
                  }}>
                  <span>🔄</span> {loadingTelemetry ? "Refreshing..." : "Refresh Telemetry"}
                </button>
              </div>

              {/* Sub-tab switcher */}
              <div style={{ display: "flex", background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 10, padding: 4, gap: 4 }}>
                {[
                  { id: "overview",   label: "Sensors Overview",               icon: Icon.shield },
                  { id: "visualizer", label: "Network Flow Visualizer 🌐",     icon: Icon.globe  },
                  { id: "processes",  label: `Processes (${liveProcesses.length})`, icon: Icon.cpu    },
                  { id: "network",    label: `Sockets (${liveNetwork.length})`,    icon: Icon.wifi   },
                ].map(tab => (
                  <button key={tab.id} onClick={() => setMonitoringTab(tab.id)}
                    style={{
                      flex: 1, padding: "8px 0", borderRadius: 7, border: "none",
                      background: monitoringTab === tab.id ? "#1a1b22" : "transparent",
                      color: monitoringTab === tab.id ? "#f4f4f5" : "#52525b",
                      fontSize: 12, fontWeight: 500, cursor: "pointer",
                      display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
                    }}>
                    <div style={{ width: 14, height: 14 }}>{tab.icon}</div>
                    {tab.label}
                  </button>
                ))}
              </div>

              {/* ── LIVE ATTACK SIMULATOR (PRESENTATION CONTROL PANEL) ── */}
              <Card style={{ padding: "16px 20px", background: "linear-gradient(135deg, rgba(99,102,241,0.06) 0%, rgba(17,19,24,1) 100%)", borderColor: "rgba(99,102,241,0.2)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ fontSize: 15 }}>⚡</span>
                    <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>Presentation Threat Simulator</p>
                  </div>
                  <span style={{ fontSize: 11, color: "#6366f1", fontWeight: 500 }}>Click to trigger immediate screen alert & live dashboard event</span>
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10 }}>
                  {[
                    { type: "process", label: "Spawn Malicious Process", sub: "Word -> PowerShell" },
                    { type: "network", label: "Trigger C2 Network Port", sub: "Outbound :4444" },
                    { type: "url",     label: "Trigger Phishing URL",    sub: "Typosquat PayPal" },
                    { type: "file",    label: "Trigger Disguised File",  sub: "Double .pdf.exe" },
                  ].map(sim => (
                    <button key={sim.type} onClick={() => handleSimulate(sim.type)} disabled={simulating}
                      style={{
                        padding: "10px 12px", borderRadius: 8, border: "1px solid #27272a",
                        background: "#111318", color: "#f4f4f5", textAlign: "left", cursor: "pointer",
                        transition: "all 0.15s",
                      }}
                      onMouseEnter={e => e.currentTarget.style.borderColor = "#6366f1"}
                      onMouseLeave={e => e.currentTarget.style.borderColor = "#27272a"}
                    >
                      <p style={{ fontSize: 12, fontWeight: 600, margin: "0 0 2px", color: "#e4e4e7" }}>{sim.label}</p>
                      <p style={{ fontSize: 10, color: "#71717a", margin: 0 }}>{sim.sub}</p>
                    </button>
                  ))}
                </div>
              </Card>

              {/* TAB 1: SENSORS OVERVIEW */}
              {monitoringTab === "overview" && (
                <>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
                    {[
                      { key: "network", label: "Network Monitor",  icon: Icon.wifi,   desc: "Observes established TCP connections and flags destinations on a list of known C2 ports." },
                      { key: "process", label: "Process Monitor",  icon: Icon.cpu,    desc: "Reports processes with suspicious names or sustained high CPU usage." },
                      { key: "file",    label: "File Monitor",     icon: Icon.file,   desc: "Watches Downloads and Desktop folders. Intercepts newly created and modified files." },
                      { key: "url",     label: "URL Monitor",      icon: Icon.globe,  desc: "Analyzes URLs via Google Safe Browsing, typosquatting heuristics, WHOIS age, and DNS." },
                    ].map(m => (
                      <Card key={m.key} style={{ padding: 20 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
                          <div style={{
                            width: 38, height: 38, borderRadius: 10, background: "#111318",
                            display: "flex", alignItems: "center", justifyContent: "center", color: "#52525b",
                          }}>
                            <div style={{ width: 18, height: 18 }}>{m.icon}</div>
                          </div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                            <span style={{
                              width: 7, height: 7, borderRadius: "50%",
                              background: MONITOR_STATUS[m.key] ? "#34d399" : "#ef4444",
                            }} />
                            <span style={{ fontSize: 12, fontWeight: 500, color: MONITOR_STATUS[m.key] ? "#34d399" : "#ef4444" }}>
                              {MONITOR_STATUS[m.key] ? "Enabled" : "Off"}
                            </span>
                          </div>
                        </div>
                        <p style={{ fontSize: 14, fontWeight: 600, color: "#f4f4f5", margin: "14px 0 6px" }}>{m.label}</p>
                        <p style={{ fontSize: 12, color: "#52525b", margin: 0, lineHeight: 1.7 }}>{m.desc}</p>
                      </Card>
                    ))}
                  </div>

                  {/* Backend connection info */}
                  <Card style={{ padding: 18 }}>
                    <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: "0 0 12px" }}>Backend Connection</p>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
                      {[
                        { label: "API", value: "localhost:8000", status: true },
                        { label: "Socket.IO", value: connected ? "Connected" : "Offline", status: connected },
                        { label: "Database", value: "PostgreSQL / Redis", status: true },
                      ].map(item => (
                        <div key={item.label} style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                          <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 6px" }}>{item.label}</p>
                          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                            <span style={{ width: 6, height: 6, borderRadius: "50%", background: item.status ? "#34d399" : "#ef4444" }} />
                            <span style={{ fontSize: 12, color: "#a1a1aa" }}>{item.value}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </Card>
                </>
              )}

              {/* TAB 2: NETWORK FLOW VISUALIZER */}
              {monitoringTab === "visualizer" && (
                <NetworkVisualizer />
              )}

              {/* TAB 2: LIVE PROCESSES */}
              {monitoringTab === "processes" && (
                <Card>
                  <div style={{ padding: "16px 20px", borderBottom: "1px solid #1a1b1f", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>Active Windows Processes</p>
                      <p style={{ fontSize: 11, color: "#52525b", margin: "2px 0 0" }}>Live telemetry sampled directly from the host operating system via psutil</p>
                    </div>
                    <span style={{ fontSize: 11, color: "#a1a1aa" }}>{liveProcesses.length} processes inspected</span>
                  </div>

                  <div style={{
                    display: "grid", gridTemplateColumns: "80px 1fr 100px 100px 100px",
                    gap: 12, padding: "10px 20px", borderBottom: "1px solid #1a1b1f",
                    fontSize: 10, color: "#52525b", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 600,
                  }}>
                    <span>PID</span>
                    <span>Process Name</span>
                    <span>CPU</span>
                    <span>Memory</span>
                    <span>Status</span>
                  </div>

                  <div style={{ maxHeight: 420, overflowY: "auto" }}>
                    {liveProcesses.length === 0 ? (
                      <div style={{ padding: 36, textAlign: "center", color: "#52525b", fontSize: 13 }}>
                        Loading running processes... Click "Refresh Telemetry" if needed.
                      </div>
                    ) : liveProcesses.map((p, i) => (
                      <div key={p.pid || i}
                        style={{
                          display: "grid", gridTemplateColumns: "80px 1fr 100px 100px 100px",
                          gap: 12, padding: "10px 20px", borderBottom: "1px solid #111318",
                          alignItems: "center", fontSize: 12,
                          background: p.status === "Suspicious" ? "rgba(239,68,68,0.05)" : "transparent",
                        }}>
                        <span style={{ fontFamily: "monospace", color: "#71717a" }}>{p.pid}</span>
                        <span style={{ fontWeight: 500, color: p.status === "Suspicious" ? "#f87171" : "#e4e4e7" }}>{p.name}</span>
                        <span style={{ color: "#a1a1aa" }}>{p.cpu}%</span>
                        <span style={{ color: "#a1a1aa" }}>{p.memory_mb} MB</span>
                        <span>
                          <span style={{
                            display: "inline-flex", alignItems: "center", gap: 5,
                            padding: "2px 8px", borderRadius: 4, fontSize: 11, fontWeight: 500,
                            background: p.status === "Suspicious" ? "rgba(239,68,68,0.12)" : "rgba(52,211,153,0.08)",
                            color: p.status === "Suspicious" ? "#ef4444" : "#34d399",
                          }}>
                            <span style={{ width: 5, height: 5, borderRadius: "50%", background: p.status === "Suspicious" ? "#ef4444" : "#34d399" }} />
                            {p.status}
                          </span>
                        </span>
                      </div>
                    ))}
                  </div>
                </Card>
              )}

              {/* TAB 3: LIVE NETWORK */}
              {monitoringTab === "network" && (
                <Card>
                  <div style={{ padding: "16px 20px", borderBottom: "1px solid #1a1b1f", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <p style={{ fontSize: 13, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>Active Network Sockets & Connections</p>
                      <p style={{ fontSize: 11, color: "#52525b", margin: "2px 0 0" }}>Live socket endpoints monitored for suspicious external destination ports</p>
                    </div>
                    <span style={{ fontSize: 11, color: "#a1a1aa" }}>{liveNetwork.length} active sockets</span>
                  </div>

                  <div style={{
                    display: "grid", gridTemplateColumns: "180px 180px 90px 80px 1fr 100px",
                    gap: 12, padding: "10px 20px", borderBottom: "1px solid #1a1b1f",
                    fontSize: 10, color: "#52525b", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 600,
                  }}>
                    <span>Local Endpoint</span>
                    <span>Remote Endpoint</span>
                    <span>Port</span>
                    <span>Proto</span>
                    <span>State</span>
                    <span>Risk</span>
                  </div>

                  <div style={{ maxHeight: 420, overflowY: "auto" }}>
                    {liveNetwork.length === 0 ? (
                      <div style={{ padding: 36, textAlign: "center", color: "#52525b", fontSize: 13 }}>
                        Loading active sockets... Click "Refresh Telemetry" if needed.
                      </div>
                    ) : liveNetwork.map((c, i) => (
                      <div key={i}
                        style={{
                          display: "grid", gridTemplateColumns: "180px 180px 90px 80px 1fr 100px",
                          gap: 12, padding: "10px 20px", borderBottom: "1px solid #111318",
                          alignItems: "center", fontSize: 12,
                          background: c.suspicious ? "rgba(239,68,68,0.06)" : "transparent",
                        }}>
                        <span style={{ fontFamily: "monospace", color: "#a1a1aa" }}>{c.local_addr}</span>
                        <span style={{ fontFamily: "monospace", color: c.suspicious ? "#f87171" : "#e4e4e7" }}>{c.remote_addr}</span>
                        <span style={{ fontFamily: "monospace", color: c.suspicious ? "#f87171" : "#a1a1aa" }}>{c.port}</span>
                        <span style={{ color: "#71717a" }}>{c.protocol}</span>
                        <span style={{ color: "#71717a", fontSize: 11 }}>{c.status}</span>
                        <span>
                          <span style={{
                            display: "inline-flex", alignItems: "center", gap: 5,
                            padding: "2px 8px", borderRadius: 4, fontSize: 11, fontWeight: 500,
                            background: c.suspicious ? "rgba(239,68,68,0.12)" : "rgba(52,211,153,0.08)",
                            color: c.suspicious ? "#ef4444" : "#34d399",
                          }}>
                            {c.suspicious ? "Suspicious" : "Clean"}
                          </span>
                        </span>
                      </div>
                    ))}
                  </div>
                </Card>
              )}
            </div>
          )}

        </div>
      </main>

      {/* ── Incident detail modal ─────────────────────────────── */}
      {selectedAlert && (
        <div onClick={() => setSelectedAlert(null)}
          style={{
            position: "fixed", inset: 0, zIndex: 50,
            background: "rgba(0,0,0,0.75)", display: "flex",
            alignItems: "center", justifyContent: "center", padding: 24,
            backdropFilter: "blur(4px)",
          }}>
          <div onClick={e => e.stopPropagation()}
            style={{
              width: "100%", maxWidth: 540,
              background: "#111318", border: "1px solid #1e2028",
              borderRadius: 16, overflow: "hidden",
            }}>
            {/* Modal header */}
            <div style={{ padding: "18px 22px", borderBottom: "1px solid #1a1b1f", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>Security Incident</p>
                <h2 style={{ fontSize: 15, fontWeight: 600, color: "#f4f4f5", margin: 0 }}>
                  {(selectedAlert.incident_type || "event").replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase())}
                </h2>
              </div>
              <button onClick={() => setSelectedAlert(null)}
                style={{ width: 30, height: 30, borderRadius: 8, border: "none", background: "#1a1b22", color: "#71717a", cursor: "pointer", display: "flex", alignItems: "center", justifyContent: "center" }}>
                <div style={{ width: 14, height: 14 }}>{Icon.x}</div>
              </button>
            </div>

            {/* Modal body */}
            <div style={{ padding: 22, display: "flex", flexDirection: "column", gap: 14, maxHeight: "75vh", overflowY: "auto" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <RiskBadge level={selectedAlert.risk_level} />
                  <StatusBadge status={selectedAlert.status || "open"} />
                </div>
                <div>
                  <span style={{ fontSize: 28, fontWeight: 700, color: "#f4f4f5" }}>{selectedAlert.risk_score ?? "—"}</span>
                  <span style={{ fontSize: 13, color: "#52525b" }}> / 100</span>
                </div>
              </div>

              <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 5px" }}>Target</p>
                <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0, wordBreak: "break-all" }}>{selectedAlert.target || "Unknown"}</p>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                  <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 5px" }}>Type</p>
                  <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0 }}>{(selectedAlert.incident_type || "—").replace(/_/g, " ")}</p>
                </div>
                <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                  <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 5px" }}>Detected</p>
                  <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0 }}>{formatTime(selectedAlert.created_at)}</p>
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                  <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 5px" }}>Assigned to</p>
                  <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0, wordBreak: "break-all" }}>{selectedAlert.assigned_to || "Unassigned"}</p>
                </div>
                <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                  <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 5px" }}>Occurrences</p>
                  <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0 }}>{selectedAlert.evidence?.occurrences ?? 1}</p>
                </div>
              </div>

              {selectedAlert.explanation && (
                <div style={{
                  background: "#0d0e12", borderRadius: 8, padding: "14px 16px",
                  border: `1px solid ${selectedAlert.explanation.needs_attention ? "rgba(239,68,68,0.3)" : "#1a1b1f"}`,
                  display: "flex", flexDirection: "column", gap: 12,
                }}>
                  <p style={{ fontSize: 14, fontWeight: 700, color: "#f4f4f5", margin: 0 }}>
                    {selectedAlert.explanation.headline}
                  </p>
                  <div>
                    <p style={{ fontSize: 10, color: "#6366f1", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>What happened</p>
                    <p style={{ fontSize: 13, color: "#d4d4d8", margin: 0, lineHeight: 1.6 }}>{selectedAlert.explanation.what_happened}</p>
                  </div>
                  {selectedAlert.explanation.evidence_points?.length > 0 && (
                    <div>
                      <p style={{ fontSize: 10, color: "#6366f1", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>What we found</p>
                      <ul style={{ margin: 0, paddingLeft: 18, color: "#a1a1aa", fontSize: 12, lineHeight: 1.7 }}>
                        {selectedAlert.explanation.evidence_points.map((p, i) => <li key={i}>{p}</li>)}
                      </ul>
                    </div>
                  )}
                  <div>
                    <p style={{ fontSize: 10, color: "#6366f1", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>Why it matters</p>
                    <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0, lineHeight: 1.6 }}>{selectedAlert.explanation.why_risky}</p>
                  </div>
                  <div>
                    <p style={{ fontSize: 10, color: "#34d399", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 4px" }}>What you should do</p>
                    <ol style={{ margin: 0, paddingLeft: 18, color: "#d4d4d8", fontSize: 12, lineHeight: 1.7 }}>
                      {selectedAlert.explanation.what_to_do.map((a, i) => <li key={i}>{a}</li>)}
                    </ol>
                  </div>
                </div>
              )}

              {selectedAlert.reasoning && (
                <div style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                  <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 6px" }}>Detection Reasoning</p>
                  <p style={{ fontSize: 12, color: "#71717a", margin: 0, lineHeight: 1.7 }}>{selectedAlert.reasoning}</p>
                </div>
              )}

              {selectedAlert.ai_report && (
                <div style={{ background: "#0d0e12", border: "1px solid rgba(99,102,241,0.2)", borderRadius: 8, padding: "12px 14px" }}>
                  <p style={{ fontSize: 10, color: "#6366f1", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 8px" }}>AI Incident Report</p>
                  <p style={{ fontSize: 12, color: "#71717a", margin: 0, lineHeight: 1.8, whiteSpace: "pre-wrap" }}>{selectedAlert.ai_report}</p>
                </div>
              )}

              {selectedAlert.evidence && (
                <details style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "12px 14px" }}>
                  <summary style={{ cursor: "pointer", fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em" }}>
                    Raw evidence
                  </summary>
                  <pre style={{ fontSize: 11, color: "#71717a", margin: "10px 0 0", overflowX: "auto", whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {JSON.stringify(selectedAlert.evidence, null, 2)}
                  </pre>
                </details>
              )}

              {/* ── Case lifecycle ───────────────────────────── */}
              <div style={{ borderTop: "1px solid #1a1b1f", paddingTop: 14 }}>
                <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 8px" }}>
                  Case actions
                </p>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  {(selectedAlert.status || "open") === "open" && (
                    <button disabled={updatingIncident}
                      onClick={() => updateIncident(selectedAlert.id, { status: "acknowledged" })}
                      style={{ ...styles.btn("ghost"), padding: "8px 12px", fontSize: 12 }}>
                      Acknowledge
                    </button>
                  )}
                  {(selectedAlert.status || "open") !== "resolved" && (
                    <button disabled={updatingIncident}
                      onClick={() => updateIncident(selectedAlert.id, { status: "resolved" })}
                      style={{ ...styles.btn("ghost"), padding: "8px 12px", fontSize: 12 }}>
                      Resolve
                    </button>
                  )}
                  {(selectedAlert.status || "open") !== "false_positive" && (
                    <button disabled={updatingIncident}
                      onClick={() => updateIncident(selectedAlert.id, { status: "false_positive" })}
                      style={{ ...styles.btn("ghost"), padding: "8px 12px", fontSize: 12 }}>
                      False positive
                    </button>
                  )}
                  {["resolved", "false_positive"].includes(selectedAlert.status || "open") && (
                    <button disabled={updatingIncident}
                      onClick={() => updateIncident(selectedAlert.id, { status: "open" })}
                      style={{ ...styles.btn("ghost"), padding: "8px 12px", fontSize: 12 }}>
                      Reopen
                    </button>
                  )}
                  {userEmail && selectedAlert.assigned_to !== userEmail && (
                    <button disabled={updatingIncident}
                      onClick={() => updateIncident(selectedAlert.id, { assigned_to: userEmail })}
                      style={{ ...styles.btn("ghost"), padding: "8px 12px", fontSize: 12 }}>
                      Assign to me
                    </button>
                  )}
                  {selectedAlert.assigned_to && (
                    <button disabled={updatingIncident}
                      onClick={() => updateIncident(selectedAlert.id, { assigned_to: null })}
                      style={{ ...styles.btn("ghost"), padding: "8px 12px", fontSize: 12 }}>
                      Unassign
                    </button>
                  )}
                </div>

                <textarea
                  value={noteDraft}
                  onChange={e => setNoteDraft(e.target.value)}
                  placeholder="Add an investigation note…"
                  rows={3}
                  style={{ ...styles.input, marginTop: 10, resize: "vertical", fontFamily: "inherit", fontSize: 12 }}
                />
                <button
                  disabled={updatingIncident || !noteDraft.trim()}
                  onClick={async () => {
                    const updated = await updateIncident(selectedAlert.id, { note: noteDraft.trim() });
                    if (updated) setNoteDraft("");
                  }}
                  style={{ ...styles.btn("primary"), padding: "8px 14px", marginTop: 8, fontSize: 12, opacity: (updatingIncident || !noteDraft.trim()) ? 0.5 : 1 }}>
                  Add note
                </button>

                <div style={{ marginTop: 16 }}>
                  <p style={{ fontSize: 10, color: "#3f3f46", textTransform: "uppercase", letterSpacing: "0.1em", margin: "0 0 8px" }}>
                    Investigation notes ({(selectedAlert.notes || []).length})
                  </p>
                  {(!selectedAlert.notes || selectedAlert.notes.length === 0) ? (
                    <p style={{ fontSize: 12, color: "#3f3f46", margin: 0 }}>No notes yet.</p>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      {selectedAlert.notes.map((n, idx) => (
                        <div key={idx} style={{ background: "#0d0e12", border: "1px solid #1a1b1f", borderRadius: 8, padding: "8px 10px" }}>
                          <p style={{ fontSize: 11, color: "#52525b", margin: "0 0 3px" }}>{n.by} · {formatTime(n.at)}</p>
                          <p style={{ fontSize: 12, color: "#a1a1aa", margin: 0, whiteSpace: "pre-wrap" }}>{n.note}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
