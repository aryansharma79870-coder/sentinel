import { useId } from "react";
import { motion } from "framer-motion";
import { SEVERITY, caseNo, timeAgo, truncate, typeLabel } from "../lib/format.js";

/* ─────────────────────────────────────────────────────────────────────────────
   The frontier layer, kept restrained: a lantern-carrying marshal drawn as an
   engraved silhouette, engraved seals for each kind of threat, and typeset
   wanted notices. Everything inherits the dossier palette.
   ───────────────────────────────────────────────────────────────────────────── */

const C = (n, a) => (a === undefined ? `rgb(var(--${n}))` : `rgb(var(--${n}) / ${a})`);

/**
 * The Marshal: a silhouette in a long duster, hat low, lantern held out.
 * mood: "watch" (calm) | "alert" (lantern burns red) | "clear" (lantern burns gold)
 */
export function Marshal({ size = 160, mood = "watch", className = "" }) {
  const id = useId().replace(/:/g, "");
  const lamp = mood === "alert" ? C("signal") : C("brass");
  return (
    <svg viewBox="0 0 220 320" width={size} height={(size * 320) / 220} className={className} role="img" aria-label="The Marshal on watch">
      <defs>
        <pattern id={`dots-${id}`} width="4" height="4" patternUnits="userSpaceOnUse">
          <circle cx="1" cy="1" r=".75" fill={C("figlight")} />
        </pattern>
        <linearGradient id={`light-${id}`} x1="1" y1="0" x2="0" y2="0">
          <stop offset="0" stopColor="#fff" stopOpacity=".55" />
          <stop offset=".45" stopColor="#fff" stopOpacity=".12" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
        <mask id={`lit-${id}`}><rect width="220" height="320" fill={`url(#light-${id})`} /></mask>
        <radialGradient id={`glow-${id}`}>
          <stop offset="0" stopColor={lamp} stopOpacity=".55" />
          <stop offset=".5" stopColor={lamp} stopOpacity=".16" />
          <stop offset="1" stopColor={lamp} stopOpacity="0" />
        </radialGradient>
        <clipPath id={`body-${id}`}>
          <path d={FIGURE} />
        </clipPath>
      </defs>

      {/* lantern light on the ground and the air */}
      <ellipse cx="172" cy="300" rx="70" ry="10" fill={lamp} opacity=".12" className="animate-flicker" />
      <circle cx="176" cy="196" r="70" fill={`url(#glow-${id})`} className="animate-flicker" />
      <ellipse cx="104" cy="304" rx="58" ry="6" fill={C("ink")} opacity=".14" />

      <g className="animate-breathe">
        {/* silhouette */}
        <path d={FIGURE} fill={C("figure")} stroke={C("figlight", 0.18)} strokeWidth=".8" />
        {/* engraving: dot shading lit from the lantern side */}
        <g clipPath={`url(#body-${id})`}>
          <rect width="220" height="320" fill={`url(#dots-${id})`} mask={`url(#lit-${id})`} />
          {/* rim light along the lantern side */}
          <path d="M146 112 C156 124 166 140 170 150 M138 112 C142 160 148 214 154 262 M128 40 C134 46 136 56 134 66"
                fill="none" stroke={C("figlight")} strokeOpacity=".45" strokeWidth="1.4" />
        </g>
        {/* badge glint */}
        <path d="M118 128 l2 4.2 4.6 .5 -3.4 3.1 1 4.5 -4.2 -2.4 -4.2 2.4 1 -4.5 -3.4 -3.1 4.6 -.5z"
              fill={C("brass")} opacity=".95" />

        {/* lantern: handle, frame, flame */}
        <g className="animate-sway" style={{ transformBox: "fill-box", transformOrigin: "50% 0%" }}>
          <path d="M170 158 q6 -10 12 0" fill="none" stroke={C("ink")} strokeWidth="2" />
          <rect x="166" y="166" width="20" height="4" fill={C("ink")} />
          <rect x="167" y="170" width="18" height="30" fill={lamp} fillOpacity=".35" stroke={C("ink")} strokeWidth="2" />
          <path d="M176 196 c-5 -4 -4 -10 0 -16 c4 6 5 12 0 16z" fill={lamp} className="animate-flicker" />
          <path d="M171 170 v30 M181 170 v30" stroke={C("ink")} strokeWidth="1" opacity=".6" />
          <rect x="165" y="200" width="22" height="5" fill={C("ink")} />
        </g>
      </g>
    </svg>
  );
}

// Hat, head, duster coat with a split, the arm reaching out for the lantern, boots.
const FIGURE = [
  // hat brim + crown (pinched)
  "M52 64 C70 54 150 54 168 64 C160 71 60 71 52 64 Z",
  "M80 62 C78 44 84 30 98 27 C104 32 116 32 122 27 C136 30 142 44 140 62 Z",
  // head and neck (under the brim)
  "M96 66 C94 80 98 92 110 94 C122 92 126 80 124 66 Z",
  "M102 92 L118 92 L120 104 L100 104 Z",
  // coat: shoulders down to a flared, split hem
  "M70 108 C82 100 138 100 150 108 C154 150 160 210 170 262 L122 268 L110 236 L98 268 L50 262 C60 210 66 150 70 108 Z",
  // near arm hanging, hand
  "M72 112 C62 146 60 176 64 204 L78 204 C78 176 82 146 88 118 Z",
  "M64 202 C62 212 70 216 78 210 L78 202 Z",
  // far arm reaching to the lantern, gloved hand
  "M140 110 C156 122 168 140 174 156 L164 162 C156 148 146 136 130 126 Z",
  "M164 152 C170 150 178 154 176 162 C172 166 166 164 164 160 Z",
  // legs and boots
  "M86 266 L84 300 L104 300 L104 270 Z",
  "M114 270 L114 300 L134 300 L132 266 Z",
  "M80 298 L106 298 L106 306 L76 306 C76 302 78 299 80 298 Z",
  "M112 298 L138 298 C140 299 142 302 142 306 L112 306 Z",
].join(" ");

/** Kept for older imports: the marshal replaces the old deputy. */
export function Deputy({ size = 120, mood = "idle", className = "" }) {
  const m = mood === "alert" ? "alert" : mood === "happy" ? "clear" : "watch";
  return <Marshal size={size} mood={m} className={className} />;
}

/** The marshal's words: a quiet quote card with a brass rule. */
export function Bubble({ children, className = "" }) {
  return (
    <div className={`border-l-2 border-brass bg-sheet/80 px-5 py-4 text-[15px] leading-relaxed text-ink backdrop-blur-sm ${className}`}>
      {children}
    </div>
  );
}

/* ─── Engraved seals (one per kind of threat) ─────────────────────────────── */

const GLYPH = {
  malicious_file: <g><path d="M-14 -20 h18 l10 10 v30 h-28z" /><path d="M4 -20 v10 h10" /><path d="M-8 2 h16 M-8 9 h12" /></g>,
  phishing_url: <g><circle r="19" /><path d="M-19 0 h38 M0 -19 c-10 12 -10 26 0 38 M0 -19 c10 12 10 26 0 38" /></g>,
  process_anomaly: <g><circle r="9" /><path d="M0 -21 v7 M0 14 v7 M-21 0 h7 M14 0 h7 M-15 -15 l5 5 M10 10 l5 5 M15 -15 l-5 5 M-10 10 l-5 5" /><circle r="15" /></g>,
  ransomware: <g><rect x="-14" y="-4" width="28" height="22" rx="2" /><path d="M-9 -4 v-6 a9 9 0 0 1 18 0 v6" /><circle cy="6" r="3" /><path d="M0 9 v5" /></g>,
  network_anomaly: <g><path d="M0 18 v-24 M-12 -2 a17 17 0 0 1 24 0 M-19 -9 a27 27 0 0 1 38 0" /><circle cy="-6" r="3" /><path d="M-10 18 h20" /></g>,
};
const SEAL_TEXT = {
  malicious_file: "· FILE · SENTINEL · FILE · SENTINEL ",
  phishing_url: "· LINK · SENTINEL · LINK · SENTINEL ",
  process_anomaly: "· PROGRAM · SENTINEL · PROGRAM ",
  network_anomaly: "· NETWORK · SENTINEL · NETWORK ",
  ransomware: "· TRIPWIRE · SENTINEL · TRIPWIRE ",
};

export function Seal({ type, level = "high", size = 96 }) {
  const id = useId().replace(/:/g, "");
  const tone = level === "low" ? C("safe") : (SEVERITY[level] || SEVERITY.high).color;
  return (
    <svg viewBox="-50 -50 100 100" width={size} height={size} aria-hidden="true">
      <defs>
        <path id={`ring-${id}`} d="M0 -38 a38 38 0 1 1 -0.01 0" />
        <pattern id={`hatch-${id}`} width="3" height="3" patternUnits="userSpaceOnUse" patternTransform="rotate(-35)">
          <line x1="0" y1="0" x2="0" y2="3" stroke={C("ink")} strokeOpacity=".22" strokeWidth=".8" />
        </pattern>
      </defs>
      <circle r="47" fill="none" stroke={tone} strokeWidth="1.6" />
      <circle r="43" fill="none" stroke={C("ink")} strokeOpacity=".5" strokeWidth=".6" />
      <text fontFamily='"IBM Plex Mono", monospace' fontSize="6.4" letterSpacing="2.2" fill={C("ink2")}>
        <textPath href={`#ring-${id}`}>{SEAL_TEXT[type] || "· SENTINEL · SENTINEL · SENTINEL "}</textPath>
      </text>
      <circle r="31" fill={`url(#hatch-${id})`} stroke={C("ink")} strokeWidth=".8" />
      <g fill="none" stroke={C("ink")} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">{GLYPH[type]}</g>
      {/* crosshair ticks */}
      <path d="M0 -31 v6 M0 31 v-6 M-31 0 h6 M31 0 h-6" stroke={tone} strokeWidth="1.4" />
    </svg>
  );
}
/** Kept for older imports. */
export const Outlaw = ({ type, level, size }) => <Seal type={type} level={level} size={size} />;

/* ─── Wanted notice ───────────────────────────────────────────────────────── */

export const POSTER_WORD = { critical: "Wanted", high: "Wanted", moderate: "Sought", low: "Cleared" };
const SEVERITY_LINE = {
  critical: "Dangerous · approach with caution",
  high: "For crimes against this computer",
  moderate: "Suspicious · for questioning",
  low: "No crime found",
};
const STATUS_STAMP = {
  acknowledged: { text: "Under watch", color: C("pen") },
  resolved: { text: "Captured", color: C("safe") },
  false_positive: { text: "Pardoned", color: C("mute") },
};

export function bounty(score) {
  return Math.round(score || 0);
}

export function PosterStamp({ text, color, className = "" }) {
  return (
    <motion.span
      initial={{ opacity: 0, scale: 1.6, rotate: -14 }}
      animate={{ opacity: 0.9, scale: 1, rotate: -8 }}
      transition={{ type: "spring", stiffness: 380, damping: 18 }}
      className={`pointer-events-none absolute z-10 whitespace-nowrap border-[2.5px] px-3 py-1 font-mono text-[13px] font-semibold uppercase tracking-[0.22em] ${className}`}
      style={{ color, borderColor: color, boxShadow: `inset 0 0 0 1px ${color}` }}
    >
      {text}
    </motion.span>
  );
}

/** A typeset wanted notice. size: "md" (board) | "sm" (dispatch) */
export function WantedPoster({ incident, onOpen, size = "md", children }) {
  const level = incident.risk_level || "low";
  const s = SEVERITY[level] || SEVERITY.low;
  const tone = level === "low" ? C("safe") : s.color;
  const stamp = STATUS_STAMP[incident.status];
  const crimes = incident.explanation?.evidence_points?.slice(0, size === "sm" ? 1 : 2) || [];
  const small = size === "sm";
  const score = Math.round(incident.risk_score || 0);

  return (
    <article className={`notice marks relative border border-ink/80 bg-sheet ${small ? "p-4" : "p-5"}`}>
      <div className="pointer-events-none absolute inset-[5px] border border-rule" />
      <button onClick={onOpen} className="relative block w-full text-left" aria-label={`Open the notice for ${incident.target}`}>
        <div className="flex items-baseline justify-between gap-2">
          <span className="label">Notice {caseNo(incident.id)}</span>
          <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em]" style={{ color: tone }}>{s.label}</span>
        </div>
        <h3 className={`display mt-2 font-[620] uppercase leading-none tracking-[0.04em] ${small ? "text-[30px]" : "text-[44px]"}`} style={{ color: tone }}>
          {POSTER_WORD[level]}
        </h3>
        <p className="label mt-1.5 !tracking-[0.2em]">{SEVERITY_LINE[level]}</p>

        <div className={`mt-4 flex items-center gap-4 border-y border-rule py-3 ${small ? "" : ""}`}>
          <div className="shrink-0"><Seal type={incident.incident_type} level={level} size={small ? 58 : 78} /></div>
          <div className="min-w-0">
            <p className={`num truncate font-semibold text-ink ${small ? "text-[13px]" : "text-[14.5px]"}`} title={incident.target}>
              {truncate(incident.target, small ? 30 : 38)}
            </p>
            <p className="display text-[14px] italic text-ink2">alias “{typeLabel(incident)}”</p>
            <p className="num mt-0.5 text-[11px] text-mute">last seen {timeAgo(incident.evidence?.last_seen_at || incident.created_at)}</p>
          </div>
        </div>

        {!small && crimes.length > 0 && (
          <ol className="mt-3 space-y-1.5">
            {crimes.map((c, i) => (
              <li key={i} className="grid grid-cols-[1.2rem_1fr] text-[13.5px] leading-snug text-ink">
                <span className="num text-[11px] text-mute">{String(i + 1).padStart(2, "0")}</span>{truncate(c, 92)}
              </li>
            ))}
          </ol>
        )}

        <div className="mt-4 flex items-end justify-between gap-3">
          <span className="label">Bounty</span>
          <span className="num leading-none" style={{ color: tone }}>
            <span className={small ? "text-[22px] font-semibold" : "text-[30px] font-semibold"}>{score}</span>
            <span className="text-[11px] text-mute"> / 100</span>
          </span>
        </div>
        <div className="mt-1.5 h-[3px] bg-stripe">
          <motion.div className="h-full" style={{ background: tone }}
                      initial={{ width: 0 }} animate={{ width: `${score}%` }} transition={{ duration: 1.1, ease: [0.16, 1, 0.3, 1], delay: 0.15 }} />
        </div>
      </button>
      {children && <div className="relative mt-4 flex flex-wrap gap-1.5">{children}</div>}
      {stamp && <PosterStamp text={stamp.text} color={stamp.color} className="right-4 top-16" />}
    </article>
  );
}
