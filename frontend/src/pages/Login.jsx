import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { api, session } from "../lib/api.js";
import { longDate } from "../lib/format.js";
import { Spinner } from "../components/ui.jsx";
import { Marshal, WantedPoster } from "../components/Western.jsx";
import { EASE, Headline } from "../components/Motion.jsx";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function passwordChecks(pw) {
  return [
    { ok: pw.length >= 8, label: "8+ characters" },
    { ok: /[a-z]/.test(pw) && /[A-Z]/.test(pw), label: "Upper & lower" },
    { ok: /\d/.test(pw), label: "A number" },
    { ok: /[^A-Za-z0-9]/.test(pw), label: "A symbol" },
  ];
}

function Field({ label, error, hint, right, ...props }) {
  return (
    <label className="block">
      <span className="flex items-baseline justify-between">
        <span className="label !text-ink">{label}</span>
        {hint && <span className="text-[12.5px] text-mute">{hint}</span>}
      </span>
      <span className="relative mt-1.5 block">
        <input {...props} className={`field h-12 text-[15px] ${right ? "pr-16" : ""} ${error ? "!border-signal" : ""}`} />
        {right}
      </span>
      {error && <span className="mt-1 block font-mono text-[12px] text-signal">✕ {error}</span>}
    </label>
  );
}

const EXAMPLE = {
  id: "7a1c93e0-example", risk_level: "critical", risk_score: 92, status: "open", incident_type: "malicious_file",
  target: "invoice_march.pdf.exe", created_at: new Date(Date.now() - 4 * 60000).toISOString(),
  explanation: { evidence_points: ["Pretends to be a PDF but is a program (double extension)", "Code is packed and hidden; injects into other programs"] },
};

export default function Login({ onLogin }) {
  const [mode, setMode] = useState("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [touched, setTouched] = useState({});
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme || "day");

  const isRegister = mode === "register";
  const checks = useMemo(() => passwordChecks(password), [password]);
  const strength = checks.filter((c) => c.ok).length;
  const strengthWord = ["—", "Weak", "Fair", "Good", "Strong"][password ? strength : 0];
  const emailError = touched.email && !EMAIL_RE.test(email) ? "That doesn't look like an email address" : "";
  const passwordError = touched.password && isRegister && password.length < 8 ? "At least 8 characters" : "";
  const canSubmit = EMAIL_RE.test(email) && password.length >= (isRegister ? 8 : 1) && !loading;

  function toggleTheme() {
    const next = theme === "day" ? "night" : "day";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("sentinel_theme", next); } catch { /* ignore */ }
    setTheme(next);
  }
  function switchMode(next) { setMode(next); setError(""); setTouched({}); }

  async function submit(e) {
    e.preventDefault();
    setTouched({ email: true, password: true });
    if (!canSubmit) return;
    setError(""); setLoading(true);
    try {
      const data = isRegister ? await api.register(email.trim(), password, name.trim()) : await api.login(email.trim(), password);
      session.save(data.access_token, email.trim());
      onLogin(email.trim());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen">
      <header className="mx-auto flex max-w-[1280px] items-center justify-between border-b border-ink px-6 py-4">
        <span className="display text-[34px] font-[640] leading-none tracking-[-0.035em] text-ink">Sentinel<span className="text-signal">.</span></span>
        <span className="label hidden sm:block">The Marshal's Office · {longDate()}</span>
        <button onClick={toggleTheme} className="btn-ghost !px-2.5 !py-1">{theme === "day" ? "☾ Night" : "☀ Day"}</button>
      </header>

      <div className="mx-auto grid max-w-[1280px] items-center gap-12 px-6 py-10 lg:grid-cols-[1.15fr_1fr] lg:py-16">
        {/* ── Left: what this is ─────────────────────────── */}
        <section className="relative">
          <motion.p className="label" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.8 }}>Endpoint security monitor</motion.p>
          <h1 className="display mt-3 max-w-[14ch] text-[48px] font-[560] leading-[0.95] tracking-[-0.03em] text-ink md:text-[68px]">
            <Headline text="A marshal for your computer." delay={0.1} />
          </h1>
          <motion.p initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.9, ease: EASE, delay: 0.45 }}
                    className="mt-5 max-w-lg text-[16.5px] leading-relaxed text-ink2">
            Sentinel watches every download, copied link, running program and network connection. When it finds a threat it posts a
            wanted notice with the evidence and the fix, and alerts you on the desktop.
          </motion.p>
          <div className="mt-10 hidden items-end gap-8 lg:flex">
            <motion.div initial={{ opacity: 0, x: -16 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 1.1, ease: EASE, delay: 0.5 }}>
              <Marshal size={150} mood="watch" />
            </motion.div>
            <motion.div className="w-[320px]" initial={{ opacity: 0, y: 24, rotate: 1.5 }} animate={{ opacity: 1, y: 0, rotate: -1 }}
                        transition={{ duration: 1.2, ease: EASE, delay: 0.7 }}>
              <WantedPoster incident={EXAMPLE} size="md" onOpen={() => {}} />
              <p className="label mt-2 text-center">An example notice</p>
            </motion.div>
          </div>
        </section>

        {/* ── Right: sign in ─────────────────────────────── */}
        <motion.section initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 1, ease: EASE, delay: 0.2 }}
                        className="marks relative border border-ink bg-sheet px-7 pb-8 pt-8 shadow-[0_40px_90px_-50px_rgb(0_0_0/.5)] sm:px-10">
          <div className="relative flex border-b border-rule" role="tablist">
            {[["login", "Sign in"], ["register", "Create account"]].map(([m, label]) => (
              <button key={m} role="tab" aria-selected={mode === m} onClick={() => switchMode(m)}
                      className={`relative flex-1 pb-3 text-[15px] transition-colors duration-300 ${mode === m ? "font-semibold text-ink" : "text-mute hover:text-ink"}`}>
                {label}
                {mode === m && <motion.span layoutId="auth-tab" className="absolute inset-x-0 -bottom-px h-[2px] bg-ink" transition={{ type: "spring", stiffness: 420, damping: 36 }} />}
              </button>
            ))}
          </div>

          <AnimatePresence mode="wait">
            <motion.div key={mode} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }} transition={{ duration: 0.35, ease: EASE }}>
              <h2 className="display mt-6 text-[30px] font-[560] leading-tight tracking-[-0.02em] text-ink">{isRegister ? "Open an account" : "Welcome back"}</h2>
              <p className="text-[14.5px] text-ink2">{isRegister ? "Takes a few seconds. Your findings stay on this computer." : "Sign in to see what the marshal found."}</p>
            </motion.div>
          </AnimatePresence>

          <form onSubmit={submit} noValidate className="mt-6 space-y-5">
            <AnimatePresence initial={false}>
              {isRegister && (
                <motion.div initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }}
                            transition={{ duration: 0.4, ease: EASE }} className="overflow-hidden">
                  <Field label="Your name" hint="optional" type="text" autoComplete="name" placeholder="Jane Doe" value={name} onChange={(e) => setName(e.target.value)} />
                </motion.div>
              )}
            </AnimatePresence>
            <Field label="Email address" type="email" autoComplete="email" autoFocus placeholder="you@example.com"
                   value={email} error={emailError} onChange={(e) => setEmail(e.target.value)}
                   onBlur={() => email && setTouched((t) => ({ ...t, email: true }))} />
            <Field label="Password" type={show ? "text" : "password"} autoComplete={isRegister ? "new-password" : "current-password"}
                   placeholder={isRegister ? "Choose a strong one" : "••••••••"} value={password} error={passwordError}
                   onChange={(e) => setPassword(e.target.value)} onBlur={() => password && setTouched((t) => ({ ...t, password: true }))}
                   right={
                     <button type="button" onClick={() => setShow((s) => !s)} aria-label={show ? "Hide password" : "Show password"}
                             className="absolute right-3 top-1/2 -translate-y-1/2 font-mono text-[11px] uppercase tracking-wider text-mute hover:text-ink">
                       {show ? "Hide" : "Show"}
                     </button>
                   } />

            {isRegister && password && (
              <div className="animate-rise">
                <div className="flex items-center gap-1">
                  {[0, 1, 2, 3].map((i) => (
                    <span key={i} className="h-1 flex-1 overflow-hidden bg-stripe">
                      <motion.span className={`block h-full ${strength >= 3 ? "bg-safe" : strength === 2 ? "bg-mod" : "bg-signal"}`}
                                   initial={false} animate={{ width: i < strength ? "100%" : "0%" }} transition={{ duration: 0.4, ease: EASE }} />
                    </span>
                  ))}
                  <span className="num ml-2 w-16 text-right text-[11px] uppercase text-ink">{strengthWord}</span>
                </div>
                <ul className="mt-2 grid grid-cols-2 gap-1 sm:grid-cols-4">
                  {checks.map((c) => (
                    <li key={c.label} className={`font-mono text-[11px] transition-colors ${c.ok ? "text-safe" : "text-mute"}`}>{c.ok ? "✓" : "·"} {c.label}</li>
                  ))}
                </ul>
              </div>
            )}

            {error && <p role="alert" className="animate-rise border-l-2 border-signal bg-signal/10 px-3 py-2.5 text-[14px] text-signal">{error}</p>}

            <button type="submit" disabled={!canSubmit} className="btn-ink h-12 w-full !text-[12.5px]">
              {loading ? <><Spinner /> {isRegister ? "Creating account" : "Signing in"}</> : <>{isRegister ? "Create account" : "Sign in"} →</>}
            </button>
          </form>

          <p className="mt-6 border-t border-rule pt-4 text-center text-[12.5px] text-mute">
            Passwords are stored as bcrypt hashes. Sessions expire on their own. Findings stay on this computer.
          </p>
        </motion.section>
      </div>
    </div>
  );
}
