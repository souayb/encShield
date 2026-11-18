// Node counterpart of core/src/ai_proxy.rs: sends the AI Analyst's API requests from
// the dev server instead of the browser, so they carry no Origin header. Some Anthropic
// organizations refuse browser (CORS) requests. Same rules as the Rust side.

export interface ProxyRequest {
  url: string;
  method: string;
  headers: [string, string][];
  body: string | null;
}

export interface ProxyResponse {
  status: number;
  headers: [string, string][];
  body: string;
}

/** Browser-only or hop-by-hop headers; the browser-access one is what marks a request as CORS. */
const DROP_REQUEST = new Set(["host", "origin", "referer", "content-length", "connection", "anthropic-dangerous-direct-browser-access"]);
/** fetch has already decoded the body, so these would describe the wrong bytes. */
const DROP_RESPONSE = new Set(["content-encoding", "content-length", "transfer-encoding", "connection"]);
const TIMEOUT_MS = 600_000;

/** Model API paths only: Anthropic or OpenAI-compatible (`/v1/...`, `.../chat/completions`, `.../models`). */
export function isModelApiPath(pathname: string): boolean {
  return pathname.includes("/v1/") || /\/chat\/completions$/.test(pathname) || /\/models(\/[^/]+)?$/.test(pathname);
}

/** Only model API calls: GET/POST, https (or http on this PC), a model API path. */
export function validateProxyRequest(r: ProxyRequest): void {
  if (r.method !== "GET" && r.method !== "POST") throw new Error("Only GET and POST are forwarded");
  let url: URL;
  try {
    url = new URL(r.url);
  } catch {
    throw new Error("Invalid API URL");
  }
  if (url.username || url.password) throw new Error("API URLs can't contain credentials");
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) throw new Error("Only https API URLs (or http on this PC) are allowed");
  if (!isModelApiPath(url.pathname)) throw new Error("Only model API paths (/v1/..., /chat/completions, /models) are forwarded");
}

export async function forwardRequest(r: ProxyRequest): Promise<ProxyResponse> {
  validateProxyRequest(r);
  const res = await fetch(r.url, {
    method: r.method,
    headers: r.headers.filter(([k]) => !DROP_REQUEST.has(k.toLowerCase())),
    body: r.body ?? undefined,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const headers: [string, string][] = [];
  res.headers.forEach((value, name) => DROP_RESPONSE.has(name.toLowerCase()) || headers.push([name, value]));
  return { status: res.status, headers, body: await res.text() };
}
