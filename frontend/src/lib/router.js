import { useCallback, useEffect, useState } from "react";

// Tiny hash router: "#/incidents?status=open" -> { page: "incidents", params }.
// Every feature has its own page and its own link.

export const PAGES = ["status", "incidents", "file", "link", "processes", "network", "response", "method"];

function parse() {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const [path, query = ""] = raw.split("?");
  const page = PAGES.includes(path) ? path : "status";
  return { page, params: Object.fromEntries(new URLSearchParams(query)) };
}

export function useRoute() {
  const [route, setRoute] = useState(parse);

  useEffect(() => {
    const onChange = () => { setRoute(parse()); window.scrollTo({ top: 0 }); };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  const go = useCallback((page, params) => {
    const sp = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => { if (v) sp.set(k, v); });
    const q = sp.toString();
    window.location.hash = `#/${page}${q ? `?${q}` : ""}`;
  }, []);

  return { ...route, go };
}
