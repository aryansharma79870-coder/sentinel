// API layer. Every authenticated call goes through `request`, which attaches
// the JWT and signs the user out on a 401 (missing/expired token).

export const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

const TOKEN_KEY = "sentinel_token";
const EMAIL_KEY = "sentinel_email";

export const session = {
  get token() { try { return localStorage.getItem(TOKEN_KEY); } catch { return null; } },
  get email() { try { return localStorage.getItem(EMAIL_KEY) || ""; } catch { return ""; } },
  save(token, email) {
    try { localStorage.setItem(TOKEN_KEY, token); localStorage.setItem(EMAIL_KEY, email); } catch { /* private mode */ }
  },
  clear() {
    try { localStorage.removeItem(TOKEN_KEY); localStorage.removeItem(EMAIL_KEY); } catch { /* ignore */ }
  },
};

/** Turn a FastAPI error body (string or list of validation errors) into text. */
function errorMessage(data, status) {
  const detail = data && data.detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => {
      const field = Array.isArray(d.loc) ? d.loc[d.loc.length - 1] : "";
      return field && field !== "body" ? `${field}: ${d.msg}` : d.msg;
    }).join(" · ");
  }
  if (typeof detail === "string") return detail;
  if (status === 413) return "That file is too large.";
  return `Request failed (${status})`;
}

async function request(path, { method = "GET", json, body, headers = {}, auth = true, raw = false } = {}) {
  const h = { ...headers };
  if (auth && session.token) h.Authorization = `Bearer ${session.token}`;
  if (json !== undefined) h["Content-Type"] = "application/json";

  let res;
  try {
    res = await fetch(`${API_URL}${path}`, {
      method,
      headers: h,
      body: json !== undefined ? JSON.stringify(json) : body,
    });
  } catch {
    throw new Error("Can't reach the Sentinel server. Is the backend running on port 8000?");
  }

  if (res.status === 401 && auth) {
    session.clear();
    window.dispatchEvent(new Event("sentinel:logout"));
  }
  if (raw) return res;

  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) throw new Error(errorMessage(data, res.status));
  return data;
}

const qs = (params) => {
  const sp = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  });
  const s = sp.toString();
  return s ? `?${s}` : "";
};

export const api = {
  login: (email, password) => request("/auth/login", { method: "POST", json: { email, password }, auth: false }),
  register: (email, password, full_name) =>
    request("/auth/register", { method: "POST", json: { email, password, full_name: full_name || null }, auth: false }),
  me: () => request("/auth/me"),

  incidents: (params) => request(`/incidents${qs(params)}`),
  incident: (id) => request(`/incidents/${id}`),
  stats: () => request("/incidents/stats/summary"),
  updateIncident: (id, changes) => request(`/incidents/${id}`, { method: "PATCH", json: changes }),
  exportCsv: async (params) => {
    const res = await request(`/incidents/export.csv${qs(params)}`, { raw: true });
    if (!res.ok) throw new Error("Export failed");
    return res.blob();
  },

  scanUrl: (url) => request("/scan/url", { method: "POST", json: { url } }),
  scanFile: (file) => {
    const form = new FormData();
    form.append("file", file);
    return request("/scan/file", { method: "POST", body: form });
  },

  processes: () => request("/monitor/processes"),
  network: () => request("/monitor/network"),
  topology: () => request("/monitor/topology"),
  tripwire: () => request("/monitor/tripwire"),

  // Response desk
  responseFor: (id) => request(`/response/incidents/${id}`),
  trust: (id, note) => request(`/response/incidents/${id}/trust`, { method: "POST", json: { note: note || null } }),
  act: (id, action) => request(`/response/incidents/${id}/actions`, { method: "POST", json: { action } }),
  trustList: () => request("/response/trust"),
  deleteTrust: (ruleId) => request(`/response/trust/${ruleId}`, { method: "DELETE" }),
  actions: () => request("/response/actions"),
  undo: (actionId) => request(`/response/actions/${actionId}/undo`, { method: "POST" }),
  simulate: (threat_type) => request("/monitor/simulate", { method: "POST", json: { threat_type } }),
};
